#!/usr/bin/env python3
"""aws_extsvc3.py — extended AWS service coverage, batch 3.

Third batch off the 426-service gap analysis, and the first written on the registry from
the start rather than retrofitted onto it. Each check is one ``CheckDef``; the severity,
compliance mapping, remediation, detail page and permission-ledger entry all fall out of
it, and a half-declared check will not import.

Every field was verified against the botocore service model before the classifier was
written — the operation exists, the field exists, and the enum values below are AWS's.

WHAT EACH SERVICE CONTRIBUTES
------------------------------
* **S3 Tables** — a table bucket is S3 with an Iceberg catalog on top, holding analytical
  data. It has its *own* policy and its *own* encryption settings, entirely separate from
  the S3 checks MonitorCloud already runs, so an S3 audit says nothing about it.
* **VPC Lattice** — ``authType`` has exactly two values, and one of them is ``NONE``.
  A Lattice service with ``NONE`` accepts requests from anything that can reach it on the
  network, with no caller identity involved at all.
* **CodeArtifact** — a permissive domain or repository policy makes your internal package
  registry readable by accounts you do not control. Package registries are a supply-chain
  position: reading them reveals your dependency graph and your internal library names.
* **Directory Service** — ``LDAPSStatus`` of ``Disabled`` means directory traffic is
  plain LDAP: credentials and directory contents in cleartext. Directories are also
  shareable across accounts, which extends an authentication boundary.
* **Managed Prometheus** — a workspace with no ``kmsKeyArn`` is on an AWS-owned key, and
  metrics are more sensitive than they look: they leak topology, hostnames and traffic
  patterns.
* **X-Ray** — ``Type`` of ``NONE`` means default encryption rather than a CMK. Traces
  carry URLs, headers and SQL fragments.

Pure functions over dicts. No boto3, no network, no I/O.
"""
from __future__ import annotations

import json
from typing import Dict, List, Optional, Sequence
from urllib.parse import unquote

from engine import aws_checkdef as _cd
from engine.aws_checkdef import CheckDef as _C, Perm as _P

__all__ = [
    "table_bucket_policy", "table_bucket_encryption",
    "lattice_auth", "lattice_auth_policy",
    "codeartifact_policy", "directory_ldaps", "directory_sharing",
    "amp_workspace", "amp_logging", "xray_encryption",
    "AUTH_NONE", "LDAPS_DISABLED", "ENC_NONE", "AES256", "parse_doc",
]

# ── verified enum values ────────────────────────────────────────────────────
AUTH_NONE = "NONE"              # vpc-lattice AuthType: NONE | AWS_IAM
AUTH_IAM = "AWS_IAM"
LDAPS_DISABLED = "Disabled"     # ds LDAPSStatus: Enabling|Enabled|EnableFailed|Disabled
LDAPS_ENABLED = "Enabled"
ENC_NONE = "NONE"               # xray EncryptionType: NONE | KMS
ENC_KMS = "KMS"
AES256 = "AES256"               # s3tables sseAlgorithm; the KMS value is aws:kms
SSE_KMS = "aws:kms"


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


def _wild(v) -> bool:
    if isinstance(v, str):
        return v.strip() == "*"
    return any(str(x).strip() == "*" for x in _l(v))


def _wide_principal(stmt: dict) -> bool:
    if stmt.get("Effect") != "Allow":
        return False
    p = stmt.get("Principal")
    return p == "*" or _wild(p) or _wild(_d(p).get("AWS"))


# ── Amazon S3 Tables ────────────────────────────────────────────────────────
def table_bucket_policy(arn: str, policy) -> dict:
    """A table bucket has its OWN policy, separate from every S3 check already run."""
    stmts = _stmts(policy)
    wide = [s for s in stmts if _wide_principal(s)]
    return {
        "arn": arn or "",
        "has_policy": bool(stmts),
        "public": bool(wide),
        "statement": (
            f"S3 Tables bucket {arn} has a resource policy granting a wildcard principal. "
            f"A table bucket holds analytics data behind its own Iceberg catalog. "
            f"Its policy is entirely separate from the S3 bucket policies checked "
            f"elsewhere, so nothing else in this scan covers it"
            if wide else ""),
    }


def table_bucket_encryption(arn: str, config: Optional[dict]) -> dict:
    """``sseAlgorithm`` of AES256 is SSE-S3; a CMK requires aws:kms."""
    c = _d(config)
    alg = c.get("sseAlgorithm") or ""
    key = c.get("kmsKeyArn") or ""
    return {
        "arn": arn or "",
        "algorithm": alg,
        "known": bool(alg),
        "kms": alg == SSE_KMS,
        "key": key,
        "statement": (
            f"S3 Tables bucket {arn} uses {alg} rather than a customer-managed KMS key. "
            f"So only the bucket policy controls access to the data. There is no "
            f"second, key-level control that you can revoke"
            if alg and alg != SSE_KMS else ""),
    }


# ── Amazon VPC Lattice ──────────────────────────────────────────────────────
def lattice_auth(service: Optional[dict]) -> dict:
    """``authType`` has two values and one of them is NONE."""
    s = _d(service)
    at = s.get("authType") or ""
    return {
        "id": s.get("id") or "",
        "name": s.get("name") or s.get("id") or "",
        "auth_type": at,
        "known": bool(at),
        "unauthenticated": at == AUTH_NONE,
        "statement": (
            f"VPC Lattice service {s.get('name') or s.get('id')} has authType NONE. It "
            f"accepts requests from anything that can reach it on the network, with no "
            f"caller identity involved at all. Lattice connects services across "
            f"VPC and account boundaries. So 'anything that can reach it' includes more "
            f"than a single VPC"
            if at == AUTH_NONE else ""),
    }


def lattice_auth_policy(name: str, policy) -> dict:
    """An AWS_IAM service whose auth policy still allows any principal."""
    stmts = _stmts(policy)
    wide = [s for s in stmts if _wide_principal(s)]
    return {
        "service": name or "",
        "has_policy": bool(stmts),
        "permissive": bool(wide),
        "statement": (
            f"VPC Lattice service {name} requires IAM auth, but its auth policy allows a "
            f"wildcard principal. The caller must authenticate, but the policy then "
            f"admits everyone. So requiring IAM only ensures that the caller has some AWS "
            f"identity"
            if wide else ""),
    }


# ── AWS CodeArtifact ────────────────────────────────────────────────────────
def codeartifact_policy(kind: str, name: str, policy) -> dict:
    """Domain and repository policies share a shape; ``kind`` names which."""
    stmts = _stmts(policy)
    wide = [s for s in stmts if _wide_principal(s)]
    return {
        "kind": kind or "",
        "name": name or "",
        "has_policy": bool(stmts),
        "public": bool(wide),
        "statement": (
            f"CodeArtifact {kind} {name} has a permissions policy granting a wildcard "
            f"principal. Your internal package registry can be read from outside your "
            f"account. Reading it shows the dependency graph and the names of internal "
            f"libraries. This is the information that a dependency-confusion attack needs"
            if wide else ""),
    }


# ── AWS Directory Service ───────────────────────────────────────────────────
def directory_ldaps(directory_id: str, settings: Optional[Sequence]) -> dict:
    """``LDAPSStatus`` of Disabled means plain LDAP: cleartext on the wire."""
    rows = [_d(x) for x in _l(settings)]
    statuses = [str(r.get("LDAPSStatus") or "") for r in rows if r.get("LDAPSStatus")]
    disabled = [s for s in statuses if s == LDAPS_DISABLED]
    failed = [s for s in statuses if s == "EnableFailed"]
    return {
        "directory": directory_id or "",
        "statuses": tuple(statuses),
        "known": bool(statuses),
        "disabled": bool(disabled),
        "failed": bool(failed),
        "statement": (
            f"Directory {directory_id} has LDAPS disabled. Directory traffic is plain "
            f"LDAP, so bind credentials and directory contents are sent over the network in "
            f"cleartext. A directory is the authentication source for everything joined "
            f"to it. This makes those credentials especially valuable"
            if disabled else
            f"Directory {directory_id} has LDAPS in EnableFailed state. LDAPS is NOT "
            f"protecting traffic. The failure is easy to miss because the setting "
            f"looks configured"
            if failed else ""),
    }


def directory_sharing(directory_id: str, shared: Optional[Sequence],
                      owned_accounts: Optional[Sequence] = None) -> dict:
    """Directories shared to accounts outside a known set."""
    trusted = {str(a) for a in _l(owned_accounts)}
    external = []
    for sh in _l(shared):
        d = _d(sh)
        acct = str(d.get("SharedAccountId") or "")
        if acct and acct not in trusted:
            external.append(acct)
    return {
        "directory": directory_id or "",
        "shared_with": tuple(sorted(set(external))),
        "shared": bool(external),
        "statement": (
            f"Directory {directory_id} is shared with account(s) "
            f"{', '.join(sorted(set(external)))}. Sharing a directory extends an "
            f"AUTHENTICATION boundary. So principals in those accounts can join "
            f"resources to your directory and authenticate against it"
            if external else ""),
    }


# ── Amazon Managed Service for Prometheus ───────────────────────────────────
def amp_workspace(workspace: Optional[dict]) -> dict:
    """No ``kmsKeyArn`` means the workspace is on an AWS-owned key."""
    w = _d(workspace)
    key = w.get("kmsKeyArn") or ""
    return {
        "id": w.get("workspaceId") or "",
        "alias": w.get("alias") or "",
        "cmk": bool(key),
        "key": key,
        "statement": (
            f"Prometheus workspace {w.get('workspaceId')} has no customer-managed KMS "
            f"key. So its metrics are encrypted with an AWS-owned key that you cannot audit or "
            f"revoke. Metrics are more sensitive than they look. They contain hostnames, "
            f"service topology and traffic patterns, which is a map of the estate"
            if not key else ""),
    }


def amp_logging(workspace_id: str, config: Optional[dict]) -> dict:
    """A workspace with no log destination."""
    c = _d(config)
    dest = _d(c.get("logGroupArn")) if isinstance(c.get("logGroupArn"), dict) else c.get("logGroupArn")
    has = bool(dest)
    return {
        "id": workspace_id or "",
        "logging": has,
        "statement": (
            f"Prometheus workspace {workspace_id} has no logging configuration, so rule "
            f"evaluation failures and ingestion errors are not recorded anywhere — a "
            f"silently broken alerting rule looks identical to one that never fired"
            if not has else ""),
    }


# ── AWS X-Ray ───────────────────────────────────────────────────────────────
def xray_encryption(config: Optional[dict]) -> dict:
    """``Type`` of NONE means default encryption rather than a CMK."""
    c = _d(config)
    t = c.get("Type") or ""
    return {
        "type": t,
        "status": c.get("Status") or "",
        "known": bool(t),
        "cmk": t == ENC_KMS,
        "key": c.get("KeyId") or "",
        "statement": (
            "X-Ray traces are encrypted with the default AWS-owned key rather than a "
            "customer-managed one (EncryptionConfig Type is NONE). Traces are not "
            "metadata. They often contain full request URLs with query strings, header "
            "values, and annotated SQL fragments. So they are a readable record of what "
            "the application does with its data"
            if t == ENC_NONE else ""),
    }


# ══════════════════════════════════════════════════════════════════════════════
# Declarations
# ══════════════════════════════════════════════════════════════════════════════
_ENC = {"PCI-DSS": "3.5.1", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1",
        "NIST": "SC-28"}
_ACC = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}
_NET = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_TLS = {"PCI-DSS": "4.2.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
_LOG = {"PCI-DSS": "10.2.1", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-2"}

CHECKS = _cd.register(
    # CIS AWS Foundations v7.0.0 2.21 -- a resource policy granting Principal "*" with no
    # restricting condition. Merged rather than added to _ACC, which is shared.
    _C(id="S3T-01", section="S3TABLES", severity="HIGH",
       compliance={**_ACC, "CIS": "2.21"},
       permissions=(
           _P("s3tables:ListTableBuckets",
              "enumerate S3 Tables buckets, which are separate resources from S3 "
              "buckets and are not covered by any existing S3 check"),
           _P("s3tables:GetTableBucketPolicy",
              "read the table bucket resource policy, which is distinct from an S3 "
              "bucket policy and governs the analytical data behind it"),
       ),
       remediation=(
           "Remove the wildcard principal from the table bucket policy. This is a "
           "separate policy from any S3 bucket policy: aws s3tables "
           "get-table-bucket-policy --table-bucket-arn <ARN> to read it, then aws "
           "s3tables put-table-bucket-policy --table-bucket-arn <ARN> --resource-policy "
           "file://scoped-policy.json naming specific principals or an "
           "aws:PrincipalOrgID condition"),
       risk=(
           "This S3 Tables bucket has a resource policy granting a wildcard principal. "
           "Check S3 Tables separately and do not treat it as part of the S3 "
           "review. A table bucket is a separate resource type with its own "
           "policy API, its own encryption settings and its own permission model. The "
           "S3 bucket-policy checks MonitorCloud already runs do not see it at all. So an "
           "account can pass every S3 check while anyone can read its analytical data. "
           "A table bucket also usually holds the aggregated part of the "
           "data estate. Iceberg tables built for analytics generally contain the joined "
           "and enriched version of what the operational stores hold. This makes a "
           "single table more revealing than the individual sources it was built from."),
       impact=("The table bucket's analytical data is readable outside your account "
               "through a policy no existing S3 check inspects."),
       steps=(
           "Read the current policy: aws s3tables get-table-bucket-policy "
           "--table-bucket-arn <ARN>",
           "Replace it with one naming specific principals, or one that requires "
           "aws:PrincipalOrgID: aws s3tables put-table-bucket-policy --table-bucket-arn "
           "<ARN> --resource-policy file://scoped-policy.json",
           "Check the individual tables too. They have their own policies: aws "
           "s3tables get-table-policy --table-bucket-arn <ARN> --namespace <NS> --name "
           "<TABLE>",
           "Treat the data as disclosed for the period the policy was open. Note that "
           "reads leave no record of each caller unless CloudTrail data events were on.")),

    _C(id="S3T-02", section="S3TABLES", severity="MEDIUM", compliance=_ENC,
       permissions=(
           _P("s3tables:GetTableBucketEncryption",
              "read sseAlgorithm to establish whether analytical data is under a "
              "customer-managed key or only SSE-S3"),
       ),
       remediation=(
           "Move the table bucket to a customer-managed key so there is a second, "
           "key-level control independent of the bucket policy: aws s3tables "
           "put-table-bucket-encryption --table-bucket-arn <ARN> "
           "--encryption-configuration sseAlgorithm=aws:kms,kmsKeyArn=<KEY_ARN>"),
       risk=(
           "This S3 Tables bucket is encrypted with SSE-S3, not a customer-managed "
           "KMS key. The data is encrypted at rest in both cases, so this is not an "
           "exposure by itself. The difference is how many independent controls are "
           "between a principal and the plaintext. With SSE-S3 the bucket policy is the "
           "only control. Anyone the policy allows can read the data, because the service "
           "decrypts it automatically. With a CMK there is a second control. It is "
           "administered separately and can be revoked without changing the bucket. "
           "This matters most when you need it: after a policy "
           "mistake, or when a principal had more access than intended. "
           "Analytical data is usually the joined and enriched version of the "
           "operational stores, so that second control is generally worth having."),
       impact=("Access to the analytical data depends on the bucket policy alone. There "
               "is no separately administered key-level control to revoke."),
       steps=(
           "Create or choose a CMK with a key policy naming the roles that legitimately "
           "read this data.",
           "Apply it: aws s3tables put-table-bucket-encryption --table-bucket-arn <ARN> "
           "--encryption-configuration sseAlgorithm=aws:kms,kmsKeyArn=<KEY_ARN>",
           "Confirm the analytics roles are in the key policy. If they are not, queries "
           "will start failing with KMS access denials, not S3 ones.")),

    _C(id="LATT-01", section="VPCLATTICE", severity="HIGH", compliance=_ACC,
       permissions=(
           _P("vpc-lattice:ListServices",
              "enumerate the Lattice services published in this account"),
           _P("vpc-lattice:GetService",
              "read authType -- NONE means the service accepts requests with no caller "
              "identity involved at all"),
       ),
       remediation=(
           "Require IAM authentication on the Lattice service instead of accepting "
           "anonymous callers: aws vpc-lattice update-service --service-identifier <ID> "
           "--auth-type AWS_IAM, then attach an auth policy scoping which principals may "
           "call it: aws vpc-lattice put-auth-policy --resource-identifier <ID> --policy "
           "file://auth-policy.json . Setting AWS_IAM without a policy denies everything, "
           "so apply both together"),
       risk=(
           "This VPC Lattice service has authType NONE. It performs no "
           "caller authentication at all. Any request that reaches it on the network "
           "is served. This matters more than an unauthenticated endpoint "
           "inside a single VPC because of the purpose of Lattice. It exists to connect "
           "services across VPC and account boundaries without the usual peering and "
           "routing work. So the set of things that can reach a Lattice service is "
           "usually much larger than the set that could reach an ordinary internal "
           "endpoint. Often it is every workload in every associated VPC across several "
           "accounts. The service mesh is doing what it was asked to do, which "
           "is to make the service broadly reachable. The authentication that was meant "
           "to be the compensating control is absent."),
       impact=("Any workload in any VPC associated with the service network can call "
               "this service with no identity. Network reachability is the only "
               "control."),
       steps=(
           "Write the auth policy FIRST. Switching to AWS_IAM without one denies "
           "everything: aws vpc-lattice put-auth-policy --resource-identifier <ID> "
           "--policy file://auth-policy.json",
           "Then require authentication: aws vpc-lattice update-service "
           "--service-identifier <ID> --auth-type AWS_IAM",
           "Check the service network's own auth type as well. Both layers are evaluated: "
           "aws vpc-lattice get-service-network --service-network-identifier <ID>",
           "Watch for 403s from legitimate callers during rollout. A principal missing "
           "from the auth policy is denied. That is the safe result, but it is "
           "disruptive if it is discovered in production.")),

    _C(id="LATT-02", section="VPCLATTICE", severity="MEDIUM", compliance=_ACC,
       permissions=(
           _P("vpc-lattice:GetAuthPolicy",
              "read the auth policy of an AWS_IAM service -- requiring authentication "
              "buys little if the authorization admits every principal"),
       ),
       remediation=(
           "Scope the Lattice auth policy to the principals that should actually call "
           "the service: aws vpc-lattice get-auth-policy --resource-identifier <ID> to "
           "read it, then aws vpc-lattice put-auth-policy --resource-identifier <ID> "
           "--policy file://scoped-auth-policy.json naming specific roles or requiring "
           "aws:PrincipalOrgID"),
       risk=(
           "This VPC Lattice service requires IAM authentication, but its auth "
           "policy allows a wildcard principal. This is reported "
           "separately from an unauthenticated service because it looks correct in a "
           "configuration review. authType is AWS_IAM, an auth policy exists, and both "
           "facts appear in any inventory as evidence the service is protected. What the "
           "policy actually says is that any caller holding any AWS identity may proceed. "
           "For a service reachable across account boundaries, that is a much larger "
           "set than the workloads that were meant to call it. Authentication and "
           "authorization are separate questions. This configuration answers the "
           "first properly and leaves the second open."),
       impact=("Any caller with any AWS identity that can reach the service is "
               "authorized. Requiring IAM establishes only that the caller exists."),
       steps=(
           "Read the policy: aws vpc-lattice get-auth-policy --resource-identifier <ID>",
           "Identify the roles that legitimately call this service before you narrow the "
           "policy. It denies anyone not listed, so an incomplete list breaks callers.",
           "Apply a scoped policy: aws vpc-lattice put-auth-policy --resource-identifier "
           "<ID> --policy file://scoped-auth-policy.json",
           "Prefer naming principals or an aws:PrincipalOrgID condition over a wildcard "
           "with an unrelated condition. That is easy to write and hard to reason "
           "about.")),

    _C(id="CART-01", section="CODEARTIFACT", severity="HIGH", compliance=_ACC,
       permissions=(
           _P("codeartifact:ListDomains",
              "enumerate CodeArtifact domains, which hold the package repositories"),
           _P("codeartifact:GetDomainPermissionsPolicy",
              "read the domain policy -- it governs every repository in the domain at "
              "once, so a permissive one is the broadest possible grant"),
           _P("codeartifact:ListRepositories",
              "enumerate the package repositories in each domain"),
           _P("codeartifact:GetRepositoryPermissionsPolicy",
              "read each repository policy to find grants to principals outside the "
              "account"),
       ),
       remediation=(
           "Remove the wildcard principal from the CodeArtifact policy: aws codeartifact "
           "get-domain-permissions-policy --domain <DOMAIN> to read it, then aws "
           "codeartifact put-domain-permissions-policy --domain <DOMAIN> --policy-document "
           "file://scoped-policy.json . Do the same per repository with "
           "get-repository-permissions-policy / put-repository-permissions-policy"),
       risk=(
           "This CodeArtifact domain or repository has a permissions policy granting a "
           "wildcard principal. This makes your internal package registry readable "
           "outside the account. The first consequence is that private code is "
           "readable. Internal packages often contain more than code: embedded "
           "configuration, endpoint addresses, and sometimes credentials committed into a "
           "library nobody expected to leave the company. The second consequence "
           "remains after you fix the first. Reading a package registry reveals "
           "your complete dependency graph and the exact names and versions of your "
           "internal libraries. That is the information a "
           "dependency-confusion attack needs. Unlike the code itself, the names "
           "cannot be made secret again once seen. A domain policy is the broader of the "
           "two, because it governs every repository in the domain at once."),
       impact=("Private packages are readable outside the account. This exposes internal "
               "library names and the dependency graph that a dependency-confusion "
               "attack requires."),
       steps=(
           "Read the domain policy first. It covers every repository: aws codeartifact "
           "get-domain-permissions-policy --domain <DOMAIN>",
           "Replace it with one naming specific accounts or an aws:PrincipalOrgID "
           "condition: aws codeartifact put-domain-permissions-policy --domain <DOMAIN> "
           "--policy-document file://scoped-policy.json",
           "Then check each repository: aws codeartifact "
           "get-repository-permissions-policy --domain <DOMAIN> --repository <REPO>",
           "Claim your internal package namespaces on the public registries as well. "
           "The names are now known, and that is what makes dependency confusion work.")),

    _C(id="DIRSVC-01", section="DIRECTORYSERVICE", severity="HIGH", compliance=_TLS,
       permissions=(
           _P("ds:DescribeDirectories",
              "enumerate the managed directories in this account and region"),
           _P("ds:DescribeLDAPSSettings",
              "read LDAPSStatus -- Disabled means bind credentials and directory "
              "contents cross the network as plain LDAP"),
       ),
       remediation=(
           "Enable LDAPS so directory traffic stops being cleartext. It needs a "
           "certificate registered against the directory first: aws ds "
           "register-certificate --directory-id <DIR_ID> --certificate-data "
           "file://cert.pem, then aws ds enable-ldaps --directory-id <DIR_ID> --type "
           "Client. Confirm with aws ds describe-ldaps-settings --directory-id <DIR_ID>, "
           "because the status can be returned as EnableFailed"),
       risk=(
           "This managed directory has LDAPS disabled, so directory traffic is plain "
           "LDAP. Bind credentials and directory contents cross the network unencrypted. "
           "A directory is not an ordinary application datastore. It is the "
           "authentication source for everything joined to it. That usually means the "
           "Windows fleet, the file shares, and often application authentication as well. "
           "Credentials captured from an LDAP bind are therefore not credentials to one "
           "system. They are credentials to the identity layer under many systems, and a "
           "bind from a service account is usually a privileged one. In practice the "
           "attacker is inside the VPC, not on the internet. That is the position "
           "an attacker reaches after any first access. It turns a single compromised "
           "instance into credential capture for the whole directory. Note also that a "
           "status of EnableFailed is reported here, because it looks configured and "
           "protects nothing."),
       impact=("Anything able to observe VPC traffic can read directory bind credentials "
               "and directory contents. This gives access to the "
               "authentication layer for every joined system."),
       steps=(
           "Register a certificate against the directory. LDAPS cannot be enabled "
           "without one: aws ds register-certificate --directory-id <DIR_ID> "
           "--certificate-data file://cert.pem",
           "Enable it: aws ds enable-ldaps --directory-id <DIR_ID> --type Client",
           "Verify the status and do not assume it, because it can end in EnableFailed: "
           "aws ds describe-ldaps-settings --directory-id <DIR_ID>",
           "Treat service-account credentials that bound over plain LDAP as exposed and "
           "rotate them. Start with any that have delegated directory rights.")),

    # LOW, not MEDIUM: the check emits WARN/PASS only -- a shared directory is a fact
    # to verify, not a defect the scanner can call. `_add` forces a WARN to LOW, so a
    # MEDIUM here advertised a severity the check could never render. See CHANGELOG
    # (bucket B) and docs/CHECK_FIRING.md.
    _C(id="DIRSVC-02", section="DIRECTORYSERVICE", severity="LOW", compliance=_ACC,
       permissions=(
           _P("ds:DescribeSharedDirectories",
              "read which accounts a directory is shared with -- sharing a directory "
              "extends an authentication boundary rather than granting access to one "
              "resource"),
       ),
       remediation=(
           "Review who the directory is shared with and remove any share not intended: "
           "aws ds describe-shared-directories --owner-directory-id <DIR_ID> to list "
           "them, then aws ds unshare-directory --directory-id <DIR_ID> --unshare-target "
           "Id=<ACCOUNT_ID>,Type=ACCOUNT"),
       risk=(
           "This directory is shared with one or more other AWS accounts. Directory "
           "sharing is a legitimate and common pattern. It is how a central identity "
           "account serves workload accounts. So this is reported for review, not "
           "as a defect. It needs review because sharing a directory "
           "is different in kind from sharing an ordinary resource. It extends an "
           "AUTHENTICATION boundary. Principals in the consuming account can join "
           "instances to your directory and authenticate against it. This means the "
           "security of your identity layer now depends on the security of every account "
           "you have shared it with. Look for a share made for a project that ended, or "
           "to an account whose ownership has since changed. Shares are easy to miss, "
           "because nothing in the owning account changes when the "
           "consuming account's security posture does."),
       impact=("Principals in the consuming accounts can join resources to your "
               "directory and authenticate against it. Your identity layer then depends "
               "on their security posture."),
       steps=(
           "List the shares and confirm each is still intended: aws ds "
           "describe-shared-directories --owner-directory-id <DIR_ID>",
           "Withdraw any that are not: aws ds unshare-directory --directory-id <DIR_ID> "
           "--unshare-target Id=<ACCOUNT_ID>,Type=ACCOUNT",
           "For shares that stay, confirm the consuming account is inside your "
           "organization and subject to the same controls.",
           "Review again on a schedule. Nothing in this account changes when the "
           "consuming account's security posture does.")),

    _C(id="AMP-01", section="PROMETHEUS", severity="MEDIUM", compliance=_ENC,
       permissions=(
           _P("aps:ListWorkspaces",
              "enumerate Managed Prometheus workspaces in this account and region"),
           _P("aps:DescribeWorkspace",
              "read kmsKeyArn -- whether metrics sit under a customer-managed key or an "
              "AWS-owned one that cannot be audited or revoked"),
       ),
       remediation=(
           "A Prometheus workspace's KMS key is set at creation and cannot be changed "
           "in place. Create a replacement with a CMK and move the remote-write "
           "targets to it: aws amp create-workspace --alias <ALIAS> --kms-key-arn "
           "<KEY_ARN>, then repoint your Prometheus servers and delete the old workspace "
           "with aws amp delete-workspace --workspace-id <OLD_ID>"),
       risk=(
           "This Managed Prometheus workspace has no customer-managed KMS key. Its "
           "metrics are held under an AWS-owned key that you cannot audit, rotate on "
           "your own schedule, or revoke. The usual objection is that metrics are not "
           "sensitive data. For the numeric values that is mostly true. The labels "
           "are the problem. Prometheus metrics carry hostnames, container and pod "
           "names, service names, namespaces, availability zones, and often "
           "customer or tenant identifiers in multi-tenant systems. Together these "
           "give an accurate, continuously updated description of the estate: what "
           "exists, what talks to what, when load moves, and which components are "
           "failing. An attacker would otherwise need considerable effort to collect "
           "information of this quality. Unlike a datastore, it is rarely "
           "considered when access is reviewed."),
       impact=("Metric labels (hostnames, service topology, tenant identifiers) are "
               "under a key you cannot audit or revoke. There is no key-level control "
               "over who reads them."),
       steps=(
           "Note that the key is fixed at creation. This is a migration, not a "
           "setting change.",
           "Create a replacement with a CMK: aws amp create-workspace --alias <ALIAS> "
           "--kms-key-arn <KEY_ARN>",
           "Repoint the Prometheus remote-write targets at the new workspace endpoint, "
           "and move any alert manager and rule-group definitions to it.",
           "Delete the old workspace once the new one is receiving data: aws amp "
           "delete-workspace --workspace-id <OLD_ID>")),

    _C(id="XRAY-01", section="XRAY", severity="MEDIUM", compliance=_ENC,
       permissions=(
           _P("xray:GetEncryptionConfig",
              "read EncryptionConfig Type -- NONE means traces are under the default "
              "AWS-owned key rather than a customer-managed one"),
       ),
       remediation=(
           "Move X-Ray to a customer-managed key so trace contents are under a key you "
           "administer: aws xray put-encryption-config --type KMS --key-id <KEY_ARN>. "
           "The setting is Region-wide, so apply it in every Region where the service is "
           "used, and confirm with aws xray get-encryption-config"),
       risk=(
           "X-Ray is using default encryption, not a customer-managed key. As "
           "with other default-encryption findings, the data is encrypted at rest in "
           "both cases. The question is who can read it and what control you have over "
           "that. Traces need more attention than telemetry usually gets. "
           "An X-Ray segment routinely records the full request URL including "
           "query string, selected headers, the downstream calls a request made, and any "
           "annotations or metadata the application chose to attach. In practice these "
           "often include identifiers, and sometimes SQL fragments or payload excerpts "
           "added during debugging and never removed. A trace store is therefore a "
           "readable log of what the application does with its data, and it was built "
           "without anyone deciding it should exist. A CMK gives a second, separately "
           "administered control over that. Note the setting is Region-wide, not "
           "per-resource, so it is easy to set in one Region and forget in others."),
       impact=("Trace contents (request URLs, headers, annotations, sometimes SQL "
               "fragments) are under an AWS-owned key. There is no key-level control "
               "over who reads them."),
       steps=(
           "Create or choose a CMK whose key policy names the roles that legitimately "
           "read traces.",
           "Apply it: aws xray put-encryption-config --type KMS --key-id <KEY_ARN>",
           "Repeat in every Region where X-Ray is used. The setting is Region-wide, "
           "not global.",
           "Confirm it took effect, because the change is asynchronous and reports a "
           "status: aws xray get-encryption-config",
           "Separately, review what your application annotates onto traces. A CMK "
           "controls who reads them but not what they contain.")),
)
