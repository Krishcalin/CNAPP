#!/usr/bin/env python3
"""aws_extsvc7.py — extended AWS service coverage, batch 7.

Seventh batch, and the first chosen **against** the ranking rather than from the top of
it. By batch 7 the highest remaining score was 14, and the heuristic — which reads
operation NAMES — had stopped discriminating: it scores CloudFormation and Firewall
Manager at 5, below AWS Wickr at 14, because their security significance is not visible
in a method name. ``GetStackPolicy`` and ``GetPolicy`` are unremarkable strings attached
to the two most consequential services in this batch.

That is a limit of the tool rather than a fault in it, and the response is to say so and
choose deliberately, not to invent a cleverer regex.

A NOTE ON THE PREFIX
--------------------
CloudFormation's checks are ``STACK-*``, not ``CFN-*``. ``CFN-01`` through ``CFN-06``
already exist in this codebase and are **CloudFront** — their remediations call
``aws cloudfront update-distribution``. Anyone reaching for ``CFN`` for CloudFormation
would have silently overwritten six live checks, which is precisely the ``SEG-01``
defect this codebase has been bitten by once already.

WHAT EACH SERVICE CONTRIBUTES
------------------------------
* **CloudFormation** — a stack is the definition of the infrastructure it owns. Without
  a stack policy, any principal who can call ``UpdateStack`` can replace or delete any
  resource in it; without a service role, stack operations run with the **caller's**
  permissions rather than a scoped one.
* **Firewall Manager** — an org-wide policy that detects non-compliance and does not
  remediate is a report, not a control, and one with no notification channel is a report
  nobody receives.
* **ECR Public** — everything in a public registry is readable by design, so the finding
  is never "it can be read". It is a policy that lets someone outside the account
  **push**.
* **Multi-Party Approval** — an approval team requiring one approver is not multi-party
  approval; it is a single point of approval with extra steps.
* **AWS Wickr** — data retention on an end-to-end encrypted messenger changes the threat
  model, in both directions. Reported as context.
* **MediaPackage v2** — a channel policy governs who may ingest to a live video channel.

Pure functions over dicts. No boto3, no network, no I/O.
"""
from __future__ import annotations

import json
from typing import Dict, List, Mapping, Optional, Sequence
from urllib.parse import unquote

from engine import aws_checkdef as _cd
from engine.aws_checkdef import CheckDef as _C, Perm as _P

__all__ = [
    "stack_policy", "stack_service_role", "fms_policy", "fms_notification",
    "ecr_public_policy", "mpa_approval_team", "wickr_retention",
    "mediapackage_policy", "WRITE_ACTIONS", "parse_doc",
]

#: ECR actions that mean WRITE. A public registry is readable by design, so a wildcard
#: grant only matters when it carries one of these.
WRITE_ACTIONS = (
    "ecr-public:*", "ecr-public:putimage", "ecr-public:initiatelayerupload",
    "ecr-public:uploadlayerpart", "ecr-public:completelayerupload",
    "ecr-public:batchdeleteimage", "ecr-public:setrepositorypolicy", "*",
)


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else []


def parse_doc(doc) -> dict:
    if isinstance(doc, dict):
        return doc
    if not isinstance(doc, (str, bytes, bytearray)):
        return {}
    if isinstance(doc, (bytes, bytearray)):
        try:
            doc = doc.decode("utf-8")
        except Exception:
            return {}
    for cand in (doc, unquote(doc)):
        try:
            v = json.loads(cand)
            return v if isinstance(v, dict) else {}
        except Exception:
            continue
    return {}


def _stmts(doc) -> List[dict]:
    st = parse_doc(doc).get("Statement")
    if isinstance(st, dict):
        st = [st]
    return [s for s in (st or []) if isinstance(s, dict)]


def _wide_principal(stmt: dict) -> bool:
    if stmt.get("Effect") != "Allow":
        return False
    p = stmt.get("Principal")
    if p == "*":
        return True
    aws = _d(p).get("AWS")
    if isinstance(aws, str):
        return aws.strip() == "*"
    return any(str(x).strip() == "*" for x in _l(aws))


def _wildcard_policy(doc) -> bool:
    return any(_wide_principal(s) for s in _stmts(doc))


# ── AWS CloudFormation ──────────────────────────────────────────────────────
def stack_policy(stack_name: str, body) -> dict:
    """A stack policy is what stops an update replacing a database."""
    has = bool(str(body or "").strip())
    return {
        "stack": stack_name or "",
        "has_policy": has,
        "statement": (
            f"CloudFormation stack {stack_name} has no stack policy, so any principal "
            f"able to call UpdateStack can replace or delete any resource the stack "
            f"owns. A stack is the definition of its infrastructure, and without a "
            f"policy an update is not bounded by what it is allowed to touch"
            if not has else ""),
    }


def stack_service_role(stack: Optional[dict]) -> dict:
    """No ``RoleARN`` means stack operations run with the CALLER's permissions."""
    s = _d(stack)
    role = s.get("RoleARN") or ""
    caps = [str(c) for c in _l(s.get("Capabilities"))]
    return {
        "stack": s.get("StackName") or s.get("StackId") or "",
        "role": role,
        "has_role": bool(role),
        "capabilities": tuple(caps),
        "iam_capable": any("IAM" in c for c in caps),
        "statement": (
            f"CloudFormation stack {s.get('StackName')} has no service role, so its "
            f"operations run with the permissions of whoever calls them rather than a "
            f"scoped role"
            + (" — and the stack is acknowledged for IAM capabilities "
               f"({', '.join(c for c in caps if 'IAM' in c)}), so a template change can "
               f"create identities with whatever the caller could have created"
               if any("IAM" in c for c in caps) else "")
            if not role else ""),
    }


# ── AWS Firewall Manager ────────────────────────────────────────────────────
def fms_policy(policy: Optional[dict]) -> dict:
    """A policy that detects and does not remediate is a report, not a control."""
    p = _d(policy)
    remediate = p.get("RemediationEnabled")
    return {
        "id": p.get("PolicyId") or "",
        "name": p.get("PolicyName") or p.get("PolicyId") or "",
        "type": p.get("SecurityServiceType") or "",
        "known": isinstance(remediate, bool),
        "remediates": remediate is True,
        "statement": (
            f"Firewall Manager policy {p.get('PolicyName') or p.get('PolicyId')} has "
            f"remediation disabled — it evaluates accounts across the organization and "
            f"reports what does not comply, and then changes nothing. The protection it "
            f"describes is not in force anywhere it was not already"
            if remediate is False else ""),
    }


def fms_notification(channel: Optional[dict], readable=True) -> dict:
    """A report nobody receives."""
    c = _d(channel)
    topic = c.get("SnsTopicArn") or ""
    return {
        "topic": topic,
        "known": readable,
        "configured": bool(topic),
        "statement": (
            "Firewall Manager has no notification channel configured, so nothing is sent "
            "when a policy finds a non-compliant account or when Firewall Manager itself "
            "cannot act. Its whole value is noticing across accounts you are not looking "
            "at, which requires somebody being told"
            if readable and not topic else ""),
    }


# ── Amazon ECR Public ───────────────────────────────────────────────────────
def ecr_public_policy(repository: str, policy) -> dict:
    """A public registry is readable by design; WRITE is the finding."""
    writers = []
    for s in _stmts(policy):
        if not _wide_principal(s):
            continue
        actions = [str(a).lower() for a in _l(s.get("Action"))] or \
                  ([str(s.get("Action")).lower()] if s.get("Action") else [])
        if any(a in WRITE_ACTIONS or a.endswith(":*") for a in actions):
            writers.append(s)
    return {
        "repository": repository or "",
        "has_policy": bool(_stmts(policy)),
        "public_write": bool(writers),
        "statement": (
            f"ECR Public repository {repository} has a policy granting WRITE to a "
            f"wildcard principal. Everything in a public registry is readable by design, "
            f"so readability is never the finding — this is: anyone can push an image "
            f"under your organization's name, and consumers pulling it have no way to "
            f"tell it apart from one you built"
            if writers else ""),
    }


# ── AWS Multi-Party Approval ────────────────────────────────────────────────
def mpa_approval_team(team: Optional[dict]) -> dict:
    """One approver is not multi-party approval."""
    t = _d(team)
    strategy = _d(t.get("ApprovalStrategy"))
    minimum = _d(strategy.get("MofN")).get("MinApprovalsRequired")
    approvers = t.get("NumberOfApprovers")
    return {
        "name": t.get("Name") or t.get("Arn") or "",
        "minimum": minimum,
        "known": isinstance(minimum, int),
        "single_approver": minimum == 1,
        "approvers": approvers,
        "statement": (
            f"Multi-Party Approval team {t.get('Name')} requires only ONE approval. The "
            f"service exists so that a consequential action needs more than one person, "
            f"and a team of one approver is a single point of approval with extra steps "
            f"— it still produces the audit trail and the sense that a control is in "
            f"place, while any single compromised or mistaken approver is sufficient"
            if minimum == 1 else ""),
    }


# ── AWS Wickr ───────────────────────────────────────────────────────────────
def _wickr_settings(settings) -> dict:
    """Normalise `GetNetworkSettings` output to a mapping.

    THE SHAPE AWS ACTUALLY RETURNS is ``{"settings": [{optionName, value, type}, ...]}``
    — a LIST of name/value pairs where every value is a STRING — not the nested object
    this module was written against. The scanner compounded it by reading
    ``networkSettings``, a key the operation does not have, so on real AWS this function
    always received ``{}`` and WKR-01 could never fire.

    Neither half could be caught by a fixture: the fixture was written from the same
    misunderstanding as the code. `tests/test_aws_api_contract.py` found it by checking
    the key against botocore's own service model, which is the only description of the
    API that nobody here wrote.

    The dict form is still accepted, because the option NAMES below are free-form
    strings the model does not enumerate — they cannot be verified offline, so they are
    left exactly as they were rather than guessed at again."""
    if isinstance(settings, Mapping):
        return dict(settings)
    out: Dict[str, object] = {}
    for item in (settings or []):
        if not isinstance(item, Mapping):
            continue
        name = item.get("optionName")
        if not name:
            continue
        raw = item.get("value")
        # Values arrive as strings; "true"/"false" are the only ones this reads.
        if isinstance(raw, str) and raw.strip().lower() in ("true", "false"):
            out[str(name)] = raw.strip().lower() == "true"
        else:
            out[str(name)] = raw
    return out


def wickr_retention(network_id: str, settings) -> dict:
    """Retention on an end-to-end encrypted messenger: context, not a defect."""
    s = _wickr_settings(settings)
    retention = _d(s.get("dataRetention"))
    enabled = retention.get("enabled") if "enabled" in retention else s.get("dataRetention")
    on = enabled is True
    return {
        "network": network_id or "",
        "retention_on": on,
        "known": isinstance(enabled, bool),
        "trusted_data_format": s.get("enableTrustedDataFormat") is True,
        "statement": (
            f"Wickr network {network_id} has data retention ENABLED, so message content "
            f"is captured to a retention bot. This is reported as CONTEXT rather than a "
            f"defect because it cuts both ways: retention is frequently a regulatory "
            f"requirement, and it is also the one configuration that takes an "
            f"end-to-end encrypted messenger and puts plaintext somewhere else. Whether "
            f"it should be on is a policy question; whether everyone using the network "
            f"knows it is on is the part worth checking"
            if on else ""),
    }


# ── AWS Elemental MediaPackage v2 ───────────────────────────────────────────
def mediapackage_policy(resource: str, policy) -> dict:
    """A channel policy governs who may ingest to a live video channel."""
    return {
        "resource": resource or "",
        "has_policy": bool(_stmts(policy)),
        "public": _wildcard_policy(policy),
        "statement": (
            f"MediaPackage channel {resource} has a policy granting a wildcard "
            f"principal. A channel policy governs who may INGEST, so a wildcard means "
            f"anyone can push content into a live stream that goes out under your name"
            if _wildcard_policy(policy) else ""),
    }


# ══════════════════════════════════════════════════════════════════════════════
# Declarations
# ══════════════════════════════════════════════════════════════════════════════
_ACC = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}
_PRIV = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
_CFG = {"PCI-DSS": "6.5.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC8.1", "NIST": "CM-6"}
_CHG = {"PCI-DSS": "6.5.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC8.1", "NIST": "CM-5"}
_LOG = {"PCI-DSS": "10.2.1", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-2"}
_INT = {"PCI-DSS": "6.3.2", "HIPAA": "164.312(c)(1)", "SOC2": "CC6.8", "NIST": "SI-7"}

CHECKS = _cd.register(
    _C(id="STACK-01", section="CLOUDFORMATION", severity="MEDIUM", compliance=_CHG,
       permissions=(
           _P("cloudformation:ListStacks",
              "enumerate the CloudFormation stacks that define infrastructure in this "
              "account and region"),
           _P("cloudformation:GetStackPolicy",
              "read the stack policy -- without one, any caller who can UpdateStack can "
              "replace or delete any resource the stack owns"),
       ),
       remediation=(
           "Attach a stack policy that denies Update:Replace and Update:Delete on the "
           "resources that must not be destroyed by an update: aws cloudformation "
           "set-stack-policy --stack-name <STACK> --stack-policy-body "
           "file://stack-policy.json. Verify with aws cloudformation get-stack-policy "
           "--stack-name <STACK>"),
       risk=(
           "This CloudFormation stack has no stack policy. A stack is the definition of "
           "the infrastructure it owns. An update to it is not a text change. It "
           "is an instruction to make the real resources match the new template, which "
           "can mean replacing or deleting live resources. A stack policy is the control "
           "that says which resources an update may not touch. Without one, every "
           "principal who can call UpdateStack can replace the database, delete the "
           "bucket, or change the security group, only by submitting a different "
           "template. The failure is usually accidental. A parameter change forces "
           "replacement of a resource nobody intended to recreate, and this is "
           "discovered when the data is already gone. The deliberate case is worse "
           "and harder to notice, because a template change looks like ordinary "
           "infrastructure work and a DeleteBucket call does not."),
       impact=("Any principal able to update the stack can replace or delete any "
               "resource it owns by submitting a different template."),
       steps=(
           "Write a policy denying Update:Replace and Update:Delete on the stateful "
           "resources: databases, buckets, anything holding data.",
           "Apply it: aws cloudformation set-stack-policy --stack-name <STACK> "
           "--stack-policy-body file://stack-policy.json",
           "Confirm: aws cloudformation get-stack-policy --stack-name <STACK>",
           "Remember a stack policy controls UPDATES only. DeleteStack is a separate "
           "action, so also turn on termination protection: aws cloudformation "
           "update-termination-protection --stack-name <STACK> "
           "--enable-termination-protection")),

    _C(id="STACK-02", section="CLOUDFORMATION", severity="MEDIUM", compliance=_PRIV,
       permissions=(
           _P("cloudformation:DescribeStacks",
              "read RoleARN and Capabilities -- without a service role, stack "
              "operations run with the permissions of whoever calls them"),
       ),
       remediation=(
           "Give the stack a limited service role so its operations stop running with the "
           "caller's permissions: aws cloudformation update-stack --stack-name <STACK> "
           "--role-arn <ROLE_ARN> --use-previous-template --capabilities "
           "CAPABILITY_NAMED_IAM. The role needs exactly what the template creates and "
           "nothing more"),
       risk=(
           "This CloudFormation stack has no service role. Its operations run with the "
           "permissions of whichever principal starts them, not with a role limited to "
           "what the stack needs. There are two consequences, and the second is the "
           "more important one. First, the caller decides how much a stack operation "
           "can reach. An administrator running an update gives "
           "that update administrator rights over everything, not only the stack's "
           "resources. Second, and more serious where the stack is acknowledged "
           "for IAM capabilities, a template is a way to create identities. A modified "
           "template can create a role with whatever permissions the caller could have "
           "granted directly. It does so through a change that looks like ordinary "
           "infrastructure work in review. A limited service role changes both of those "
           "from 'whatever the caller has' into 'what this stack is allowed to do'."),
       impact=("Stack operations run with the caller's permissions, so they can reach "
               "whatever that principal holds, not only what the stack needs."),
       steps=(
           "Find out what the template creates before writing the role. A role with "
           "too few permissions fails the next deployment.",
           "Attach it: aws cloudformation update-stack --stack-name <STACK> --role-arn "
           "<ROLE_ARN> --use-previous-template --capabilities CAPABILITY_NAMED_IAM",
           "Pay particular attention to stacks acknowledged for CAPABILITY_NAMED_IAM. "
           "Those are the ones that can create identities.",
           "Consider denying cloudformation:UpdateStack without a role-arn condition in "
           "an SCP, so the limited role cannot be bypassed by omitting it.")),

    _C(id="FMS-01", section="FIREWALLMANAGER", severity="MEDIUM", compliance=_CFG,
       permissions=(
           _P("fms:ListPolicies",
              "enumerate the Firewall Manager policies applied across the organization"),
           _P("fms:GetPolicy",
              "read RemediationEnabled -- a policy that detects and does not remediate "
              "reports non-compliance without changing it"),
       ),
       remediation=(
           "Turn remediation on so the policy enforces and does not only report: aws "
           "fms put-policy --policy file://policy.json with RemediationEnabled set to "
           "true. Read the current definition first with aws fms get-policy --policy-id "
           "<ID>, and expect it to start changing resources in member accounts"),
       risk=(
           "This Firewall Manager policy has remediation disabled. Firewall Manager "
           "exists to apply a security configuration (a WAF web ACL, a security group "
           "baseline, a Shield protection) in the same way across every account in an "
           "organization, including the ones nobody is currently looking at. With "
           "remediation off it still evaluates those accounts and still reports which "
           "ones do not comply. Then it does nothing about it. The difference matters "
           "because people rely on the fact that the policy exists. A security review "
           "that finds Firewall Manager configured with a WAF policy across the "
           "organization will reasonably conclude the WAF is applied organization-wide. "
           "In fact, non-compliance is only being counted in a place nobody reads. A "
           "control that reports is useful. A control that reports, and that people "
           "believe enforces, is worse than having neither."),
       impact=("Non-compliant accounts are detected and left non-compliant, while the "
               "policy's existence suggests the protection is applied organization-wide."),
       steps=(
           "Read the current policy: aws fms get-policy --policy-id <ID>",
           "Understand what enabling remediation will change in member accounts before "
           "doing it. It will start modifying resources.",
           "Enable it: aws fms put-policy --policy file://policy.json with "
           "RemediationEnabled true.",
           "Check compliance afterwards. Do not assume it: aws fms "
           "get-compliance-detail --policy-id <ID> --member-account <ACCOUNT_ID>")),

    _C(id="FMS-02", section="FIREWALLMANAGER", severity="MEDIUM", compliance=_LOG,
       permissions=(
           _P("fms:GetNotificationChannel",
              "read whether an SNS topic is configured -- without one nothing is sent "
              "when a policy finds a non-compliant account"),
       ),
       remediation=(
           "Configure a notification channel so Firewall Manager findings reach someone: "
           "aws fms put-notification-channel --sns-topic-arn <TOPIC_ARN> --sns-role-name "
           "<ROLE_NAME>. Subscribe a real destination to the topic. Do not leave it "
           "unsubscribed"),
       risk=(
           "Firewall Manager has no notification channel configured, so nothing is sent "
           "when a policy finds a non-compliant account or when Firewall Manager itself "
           "fails to apply a protection. The entire value of the service is that it "
           "notices things in accounts nobody is watching: a new account created by a "
           "team that skipped the baseline, a security group opened in a subsidiary's "
           "environment, a WAF association removed. Noticing only helps if somebody is "
           "told. Here the finding goes to a console that, by design, is not "
           "where anyone is looking. It is worse when remediation is also disabled. A "
           "policy that neither fixes nor reports outward is a control that exists "
           "only in the configuration and does nothing, while every architecture review "
           "shows it as evidence of organization-wide enforcement."),
       impact=("Non-compliance findings and Firewall Manager's own failures are recorded "
               "only in a console nobody is watching."),
       steps=(
           "Create or choose an SNS topic with a real subscriber. A topic with no "
           "subscriber is the same gap, one step later.",
           "Configure it: aws fms put-notification-channel --sns-topic-arn <TOPIC_ARN> "
           "--sns-role-name <ROLE_NAME>",
           "Confirm: aws fms get-notification-channel",
           "Check whether remediation is also disabled on the policies. The two "
           "together mean the control does nothing at all.")),

    _C(id="ECRPUB-01", section="ECRPUBLIC", severity="HIGH", compliance=_INT,
       permissions=(
           _P("ecr-public:DescribeRepositories",
              "enumerate the public container repositories this account publishes"),
           _P("ecr-public:GetRepositoryPolicy",
              "read the repository policy -- a public registry is readable by design, so "
              "the finding is a wildcard grant that carries WRITE"),
       ),
       remediation=(
           "Remove the wildcard write grant from the public repository policy: aws "
           "ecr-public get-repository-policy --repository-name <REPO> to read it, then "
           "aws ecr-public set-repository-policy --repository-name <REPO> --policy-text "
           "file://scoped-policy.json naming only the principals that should push. Then "
           "audit every image tag currently published"),
       risk=(
           "This ECR Public repository has a policy granting write actions to a wildcard "
           "principal. It is important to be exact about what the problem is. "
           "Everything in a public registry is readable by anyone, on purpose, so "
           "readability is never the finding. Write is. Anyone matching that wildcard can "
           "push an image into a repository published under your organization's name. "
           "Consumers pulling it cannot tell it apart from an image you "
           "built. The registry namespace IS the proof of origin for a public image, "
           "which is exactly why supply-chain attacks target it. The attacker does not "
           "need to compromise your build pipeline if they can publish through it. "
           "Overwriting an existing tag is the most serious case, because everything "
           "already pulling that tag gets the new content. The consumer takes no action "
           "and does not know."),
       impact=("Anyone can publish images under your organization's public namespace, and "
               "consumers cannot tell them apart from images you built."),
       steps=(
           "Read the policy: aws ecr-public get-repository-policy --repository-name "
           "<REPO>",
           "Replace it with one naming only the principals that should push: aws "
           "ecr-public set-repository-policy --repository-name <REPO> --policy-text "
           "file://scoped-policy.json",
           "Audit what is currently published, particularly tags that were overwritten: "
           "aws ecr-public describe-images --repository-name <REPO>",
           "Sign images so consumers can verify the origin without relying on the "
           "registry namespace. This is the long-term fix, not the immediate one.")),

    _C(id="MPA-01", section="MULTIPARTYAPPROVAL", severity="HIGH", compliance=_ACC,
       permissions=(
           _P("mpa:ListApprovalTeams",
              "enumerate the Multi-Party Approval teams configured in this account"),
           _P("mpa:GetApprovalTeam",
              "read MinApprovalsRequired -- a team requiring one approval is a single "
              "point of approval rather than multi-party approval"),
       ),
       remediation=(
           "Raise the approval threshold above one, which is what makes it multi-party: "
           "aws mpa update-approval-team --arn <TEAM_ARN> --approval-strategy "
           "MofN={MinApprovalsRequired=2} --approvers file://approvers.json. Confirm the "
           "team has enough distinct approvers that two approvals can be reached"),
       risk=(
           "This Multi-Party Approval team requires only one approval. The service exists "
           "for a single purpose: to make an important action require more than one "
           "person, so that no individual can carry it out, whether compromised, "
           "mistaken, or acting alone. A team with a threshold of one does not do that. "
           "This matters because it is worse than having no "
           "approval workflow at all. It produces every record that a real one "
           "produces. The "
           "action is submitted, an approval is recorded, an audit trail exists, and a "
           "reviewer looking at the configuration sees a multi-party approval control in "
           "place. People believe they have separation of duties. What they really have "
           "is a logging mechanism with a confirmation step. A "
           "single compromised approver credential is enough, and the resulting "
           "record looks entirely legitimate."),
       impact=("A single approver, or a single compromised approver credential, can "
               "authorise the action that the team exists to require several people for."),
       steps=(
           "Before raising the threshold, confirm the team has enough distinct "
           "approvers for it to work. Otherwise approvals will stop.",
           "Raise it: aws mpa update-approval-team --arn <TEAM_ARN> --approval-strategy "
           "MofN={MinApprovalsRequired=2} --approvers file://approvers.json",
           "Check the approvers are really different people, not several "
           "identities belonging to one. The threshold counts approvals, not people.",
           "Review which actions the team approves. Look for a threshold of two on an "
           "unimportant action and a threshold of one on an important one.")),

    _C(id="WKR-01", section="WICKR", severity="INFO", compliance=_LOG,
       permissions=(
           _P("wickr:ListNetworks",
              "enumerate the Wickr networks in this account"),
           _P("wickr:GetNetworkSettings",
              "read whether data retention is enabled -- on an end-to-end encrypted "
              "messenger that changes the threat model in both directions"),
       ),
       remediation=(
           "This is context, not a defect, so the action is to confirm the "
           "setting matches the policy you intend. Read it with aws wickr "
           "get-network-settings --network-id <ID>. Change it only on purpose with aws "
           "wickr update-network-settings --network-id <ID>. If retention is on, confirm "
           "users are informed and the retention bot's storage is protected accordingly"),
       risk=(
           "This Wickr network has data retention enabled. Message content is "
           "captured to a retention bot and does not exist only between endpoints. This "
           "is reported as CONTEXT and not as a defect, on purpose. It can be right or "
           "wrong, and which one depends entirely on the organization. Retention is "
           "often a strict regulatory requirement, for example for financial "
           "communications supervision, legal hold or records management. A regulated "
           "firm running Wickr without it has a compliance problem, not a security one. "
           "But it is also the single configuration that takes an end-to-end encrypted "
           "messenger and puts plaintext in durable storage. That makes a compromise "
           "of that storage more valuable, and it moves the confidentiality boundary "
           "from the endpoints to a bot and its storage. The question to ask is not "
           "whether retention should be on. Ask whether the people using the network "
           "know that it is on, and whether the retention store is protected as the "
           "sensitive archive it now is."),
       impact=("Message content is captured to a retention bot. This moves the "
               "confidentiality boundary from the endpoints to that bot's storage."),
       steps=(
           "Confirm the setting matches intended policy: aws wickr get-network-settings "
           "--network-id <ID>",
           "If retention is required, treat the retention store as a sensitive archive. "
           "Encrypt it with a customer-managed key and restrict who can read it.",
           "Confirm users are informed that retention is active. In several "
           "jurisdictions that is a legal requirement, not only good practice.",
           "If retention is not required, disable it on purpose. Do not leave it on "
           "only because it was already on: aws wickr update-network-settings --network-id <ID>")),

    _C(id="MPV-01", section="MEDIAPACKAGE", severity="MEDIUM", compliance=_INT,
       permissions=(
           _P("mediapackagev2:ListChannelGroups",
              "enumerate MediaPackage channel groups in this account"),
           _P("mediapackagev2:GetChannelPolicy",
              "read the channel policy -- it governs who may INGEST to a live video "
              "channel, not merely who may watch it"),
       ),
       remediation=(
           "Remove the wildcard principal from the channel policy so only your encoders "
           "may ingest: aws mediapackagev2 get-channel-policy --channel-group-name "
           "<GROUP> --channel-name <CHANNEL> to read it, then aws mediapackagev2 "
           "put-channel-policy --channel-group-name <GROUP> --channel-name <CHANNEL> "
           "--policy file://scoped-policy.json"),
       risk=(
           "This MediaPackage channel has a policy granting a wildcard principal. A "
           "channel policy controls INGEST, not playback. This must be clear. The "
           "finding is not that people can watch the stream. It is "
           "that people can send content into it. Anyone matching the wildcard can push "
           "content into a "
           "live channel that is distributed under your organization's name, to whatever "
           "audience the stream reaches, in real time. For live video the timing is the "
           "problem. Content that goes out during a broadcast has already reached the "
           "audience by the time anyone notices. The usual fixes for a defaced "
           "asset do not apply, because there is nothing to take down afterwards. It "
           "also gets the trust of your distribution. Viewers cannot tell "
           "injected content apart from the intended feed."),
       impact=("Anyone can push content into a live stream distributed under your name. "
               "It reaches the audience in real time, and there is no chance to stop it."),
       steps=(
           "Read the policy: aws mediapackagev2 get-channel-policy --channel-group-name "
           "<GROUP> --channel-name <CHANNEL>",
           "Replace it with one naming only your encoders or ingest roles: aws "
           "mediapackagev2 put-channel-policy --channel-group-name <GROUP> "
           "--channel-name <CHANNEL> --policy file://scoped-policy.json",
           "Check the origin endpoint policies separately. Those control playback and "
           "are a different question: aws mediapackagev2 get-origin-endpoint-policy",
           "Confirm ingest credentials are limited to one channel each and not shared "
           "across the estate.")),
)
