#!/usr/bin/env python3
"""aws_checkdef.py — declare a check ONCE, derive every map from it.

A new check currently costs edits in five places: ``CHECK_SEVERITY``,
``COMPLIANCE_MAP`` and ``REMEDIATION_MAP`` in ``aws_live_scanner``, ``FINDING_DETAIL``
in ``aws_finding_detail``, and ``REQUIREMENTS`` in ``aws_perm_ledger``. At the 385-check
mark that was tolerable. With 110 uncovered services still to go it is the dominant cost
of adding coverage, and — worse — it is five chances to get one check half-declared.

The existing ``test_check_maps_lockstep`` catches a half-declared check, and it is a good
test. But it catches it *afterwards*. A ``CheckDef`` cannot be constructed at all unless
every projection is present and well-formed, which moves the same invariant from
test-time to definition-time: the failure mode stops being "someone forgot the detail
page" and becomes "this does not import".

WHAT THIS DOES NOT DO
----------------------
It does **not** migrate the 399 existing checks. Rewriting nearly four hundred hand-
authored entries to prove a point would be a large, risky diff with no behavioural
benefit, and the literals are perfectly readable where they are. This is a *second*,
additive path that new checks use; the old literals keep working untouched.

THE COLLISION GUARD IS THE POINT
---------------------------------
Merging by ``dict.update`` bypasses the duplicate-key ratchet, which parses dict
*literals* as source and therefore cannot see a registry merge. So ``merge_*`` refuses to
overwrite an id that already exists in the target map. That is the SEG-01 defect —
a new check silently replacing a real one's remediation, with nothing failing anywhere —
caught structurally rather than by a test that happened to be written.

EVERY CLOUD, NOT ONLY AWS (F6 of docs/MULTICLOUD_ROADMAP.md)
-------------------------------------------------------------
The name stays ``aws_checkdef`` (the "no rename" rule), but a declaration now names its
``provider`` and is validated by that provider's rules (``PROVIDER_RULES``):

  * its id carries the provider's prefix — ``AZ-``, ``GCP-``, ``OCI-``, ``ALI-``,
    ``K8S-`` — and an AWS id may not borrow one, so ids never collide across clouds;
  * its remediation carries that provider's runnable CLI (``az``, ``gcloud``, ``oci``,
    ``aliyun``, ``kubectl``), as an AWS one must carry ``aws``;
  * every ``Perm`` is checked against that provider's READ grammar, and the data-plane
    reads the charter routes through separate opt-in identities (object bytes, secret
    values, BigQuery rows, Kubernetes Secrets) are refused at definition time;
  * a non-AWS check MUST declare its permissions. AWS keeps them optional only because
    its ledger predates the registry; a new cloud has no such history to honour.

The projections and merges default to ``provider="aws"``: the AWS scanner's maps, the
finding-detail catalogue and the IAM ledger receive exactly the AWS registrations they
always did, and a check registered for another cloud can never leak into an AWS report.

Pure. No boto3, no network, no I/O, and no import of the modules it feeds.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Mapping, Optional, Sequence, Tuple

__all__ = [
    "CheckDef", "Perm", "REGISTRY", "register", "reset",
    "severities", "compliance", "remediation", "detail", "permissions",
    "merge_maps", "merge_detail", "merge_requirements", "for_provider",
    "SEVERITIES", "FRAMEWORKS", "READ_VERBS", "PROVIDERS", "PROVIDER_RULES",
]

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

#: Every check carries all four, because the evidence pack's denominator counts
#: controls rather than findings — a missing framework silently shrinks it.
FRAMEWORKS = ("PCI-DSS", "HIPAA", "SOC2", "NIST")

#: The charter is read-only-of-CONFIG. A declaration naming any other verb is a
#: charter violation, so it is rejected here rather than reviewed later.
READ_VERBS = ("Describe", "Get", "List", "BatchGet", "Lookup", "Select", "Search")

#: The providers a check may be declared for (the same names engine/cnapp_ref uses).
PROVIDERS = ("aws", "azure", "gcp", "oracle", "alibaba", "kubernetes")


def _aws_perm(action: str) -> Optional[str]:
    if ":" not in action:
        return "not a service-qualified IAM action"
    if not action.split(":", 1)[1].startswith(READ_VERBS):
        return ("not a read verb. MonitorCloud is read-only-of-CONFIG; a declaration naming "
                "a write action is a charter violation")
    return None


_AZURE_ACTION = re.compile(r"^Microsoft\.[A-Za-z]+(/[A-Za-z0-9.\-]+)+/read$")
#: A Microsoft Graph application permission that only reads: ``Policy.Read.All``,
#: ``RoleManagement.Read.Directory``. ``ReadWrite`` (and anything else) is refused.
_GRAPH_READ = re.compile(r"^[A-Z][A-Za-z]+\.Read(\.[A-Z][A-Za-z]+)?$")


def _azure_perm(action: str) -> Optional[str]:
    # Control-plane Actions only, or a read-only Microsoft Graph application permission
    # (the Entra checks). listKeys/action (and every other /action) returns credentials
    # or performs work; DataActions are granted to a separate opt-in identity (the
    # sampler / layer-pull apps), never declared by a posture check.
    if _GRAPH_READ.match(action):
        return None
    if "/action" in action.lower() or "listkeys" in action.lower():
        return "an Azure /action (listKeys and the like) is not a read of configuration"
    if not _AZURE_ACTION.match(action):
        return ("neither an Azure control-plane read Action (Microsoft.<RP>/<type>/read) "
                "nor a read-only Microsoft Graph permission (<Area>.Read.<Scope>)")
    return None


_GCP_PERMISSION = re.compile(r"^[a-z][a-zA-Z0-9]*(\.[a-zA-Z0-9]+){1,3}$")
_GCP_READ_VERBS = ("get", "list", "getIamPolicy", "search", "analyze", "query")
#: Read-shaped names that return CONTENT rather than configuration.
_GCP_DATA_READS = {"storage.objects.get", "bigquery.tables.getData",
                   "secretmanager.versions.access", "datastore.entities.get",
                   "spanner.databases.read", "bigtable.tables.readRows"}


def _gcp_perm(action: str) -> Optional[str]:
    if not _GCP_PERMISSION.match(action):
        return "not a GCP IAM permission (service.resource.verb)"
    if action in _GCP_DATA_READS:
        return "reads content, not configuration; the charter routes that to an opt-in role"
    if not action.rsplit(".", 1)[1].startswith(_GCP_READ_VERBS):
        return "not a read verb (get / list / getIamPolicy / search / analyze / query)"
    return None


_OCI_STATEMENT = re.compile(r"^(inspect|read) [a-z][a-z0-9\-]*$")
#: In OCI, `read` on these returns the data itself (object bytes, secret contents), and
#: `all-resources` is the onboarding grant (with its exclusions), never a check's.
_OCI_DATA_TYPES = {"objects", "object-family", "secret-bundles", "secret-family",
                   "all-resources"}


def _oracle_perm(action: str) -> Optional[str]:
    if not _OCI_STATEMENT.match(action):
        return "not an OCI policy grant of the form '<inspect|read> <resource-type>'"
    if action.split(" ", 1)[1] in _OCI_DATA_TYPES:
        return "an OCI read of this resource type returns data, not configuration"
    return None


_ALIBABA_ACTION = re.compile(r"^[a-z][a-z0-9\-]*:[A-Z][A-Za-z0-9]+$")
_ALIBABA_READ_VERBS = ("Describe", "List", "Get", "Query", "Check")
_ALIBABA_DATA_READS = {"oss:GetObject", "kms:GetSecretValue", "kms:Decrypt",
                       "cs:DescribeClusterUserKubeconfig"}


def _alibaba_perm(action: str) -> Optional[str]:
    if not _ALIBABA_ACTION.match(action):
        return "not a RAM action (service:Action)"
    if action in _ALIBABA_DATA_READS:
        return "reads content or credentials, not configuration"
    if not action.split(":", 1)[1].startswith(_ALIBABA_READ_VERBS):
        return "not a read verb (Describe / List / Get / Query / Check)"
    return None


_K8S_RULE = re.compile(r"^(get|list|watch) [a-z][a-z0-9.\-]*(/[a-z]+)?$")
#: list secrets returns their VALUES whatever request shape the hub uses; nodes/proxy GET
#: is kubelet RCE; exec/attach/token mint credentials or run code.
_K8S_REFUSED = {"secrets", "nodes/proxy", "pods/exec", "pods/attach", "pods/portforward",
                "serviceaccounts/token"}


def _kubernetes_perm(action: str) -> Optional[str]:
    if not _K8S_RULE.match(action):
        return "not a Kubernetes RBAC read of the form '<get|list|watch> <resource>'"
    if action.split(" ", 1)[1] in _K8S_REFUSED:
        return "this grant reads secret values or reaches a node; never a posture check's"
    return None


#: provider -> (id prefix, runnable CLI marker in remediation, Perm validator).
#: AWS's id "prefix" is empty: its ids predate this table and only have to avoid
#: borrowing another provider's.
PROVIDER_RULES: Dict[str, Tuple[str, str, Callable[[str], Optional[str]]]] = {
    "aws": ("", "aws ", _aws_perm),
    "azure": ("AZ-", "az ", _azure_perm),
    "gcp": ("GCP-", "gcloud ", _gcp_perm),
    "oracle": ("OCI-", "oci ", _oracle_perm),
    "alibaba": ("ALI-", "aliyun ", _alibaba_perm),
    "kubernetes": ("K8S-", "kubectl ", _kubernetes_perm),
}
_OTHER_PREFIXES = tuple(p for p, _, _ in PROVIDER_RULES.values() if p)


def _rules(provider: str):
    if provider not in PROVIDER_RULES:
        raise ValueError(f"provider {provider!r} is not one of {PROVIDERS}")
    return PROVIDER_RULES[provider]


@dataclass(frozen=True)
class Perm:
    """One permission a check needs, and why. The justification is not decoration:
    declining a grant has to name what it costs, and a reason nobody can read is a
    permission nobody can refuse on the merits.

    ``action`` is in the provider's own vocabulary: an IAM action (AWS), an Azure RBAC
    Action, a GCP IAM permission, an OCI ``<verb> <resource-type>`` grant, a RAM action
    (Alibaba), or a Kubernetes ``<verb> <resource>`` rule."""
    action: str
    why: str
    provider: str = "aws"

    def __post_init__(self):
        problem = _rules(self.provider)[2](self.action)
        if problem:
            raise ValueError(f"{self.action}: {problem}")
        if len(self.why) < 31:
            raise ValueError(
                f"{self.action}: justification is {len(self.why)} chars. Say what the "
                f"read buys and what declining it costs — the ledger is read by someone "
                f"deciding whether to grant it")


@dataclass(frozen=True)
class CheckDef:
    """One check, declared once.

    Construction validates every projection, so a half-declared check cannot exist.
    The alternative — five separate literals and a test that notices later — is how
    a check ends up scoring without anything that explains or fixes it."""
    id: str
    section: str
    severity: str
    compliance: Mapping[str, str]
    remediation: str
    risk: str
    impact: str
    steps: Tuple[str, ...]
    permissions: Tuple[Perm, ...] = ()
    provider: str = "aws"

    def __post_init__(self):
        prefix, cli, _ = _rules(self.provider)
        if not self.id or "-" not in self.id:
            raise ValueError(f"{self.id!r}: a check id looks like PREFIX-NN")
        if prefix and not self.id.startswith(prefix):
            raise ValueError(
                f"{self.id}: a {self.provider} check id starts with {prefix!r}, so ids "
                f"never collide across clouds")
        if not prefix and self.id.upper().startswith(_OTHER_PREFIXES):
            raise ValueError(
                f"{self.id}: an AWS check may not borrow another provider's id prefix "
                f"{_OTHER_PREFIXES}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: severity {self.severity!r} not in {SEVERITIES}")
        missing = [f for f in FRAMEWORKS if not self.compliance.get(f)]
        if missing:
            raise ValueError(
                f"{self.id}: compliance missing {missing}. All four are required — the "
                f"evidence pack counts controls, so a gap silently shrinks a denominator")
        if cli not in self.remediation:
            raise ValueError(
                f"{self.id}: remediation carries no runnable {cli.strip()} CLI command. "
                f"Advice an operator cannot execute is not remediation")
        wrong = sorted({p.provider for p in self.permissions} - {self.provider})
        if wrong:
            raise ValueError(
                f"{self.id}: a {self.provider} check declares {wrong} permissions — a "
                f"grant is requested from the cloud the check reads")
        if self.provider != "aws" and not self.permissions:
            raise ValueError(
                f"{self.id}: a {self.provider} check must declare the read permissions it "
                f"needs, so the onboarding grant is derived rather than guessed")
        if len(self.risk) < 200:
            raise ValueError(
                f"{self.id}: risk is {len(self.risk)} chars. The detail page is what a "
                f"reviewer reads to decide whether the finding is real; a sentence is "
                f"not enough to make that call")
        if not self.impact:
            raise ValueError(f"{self.id}: impact is empty")
        if len(self.steps) < 2:
            raise ValueError(
                f"{self.id}: give at least two remediation steps — a single step is "
                f"almost always missing the verification that follows it")

    # ── projections ─────────────────────────────────────────────────────────
    def as_detail(self) -> dict:
        return {"risk": self.risk, "impact": self.impact, "steps": list(self.steps)}


#: id -> CheckDef. Ordered by declaration, which keeps generated maps readable.
REGISTRY: Dict[str, CheckDef] = {}


def register(*defs: CheckDef) -> Tuple[CheckDef, ...]:
    """Add checks to the registry, rejecting a duplicate id outright.

    A duplicate id is the SEG-01 defect: Python dict literals accept one silently and
    the last wins, so a new check can replace a real one's remediation with nothing
    failing anywhere. Here it is a hard error at import."""
    for d in defs:
        if not isinstance(d, CheckDef):
            raise TypeError(f"register() takes CheckDef, got {type(d).__name__}")
        if d.id in REGISTRY:
            raise ValueError(
                f"{d.id}: already registered. Pick a free id — a duplicate silently "
                f"overwrites the earlier check everywhere it is merged")
        REGISTRY[d.id] = d
    return defs


def reset() -> Dict[str, CheckDef]:
    """Clear the registry and RETURN what was in it, so a caller can put it back.

    Tests only, and handle the return value. The registry is module-global and modules
    register at import — which happens once per session — so clearing it without
    restoring wipes every real registration for the rest of the run. That is not
    hypothetical: an autouse fixture did exactly this and took eleven batch-2 tests with
    it, all of which passed in isolation."""
    saved = dict(REGISTRY)
    REGISTRY.clear()
    return saved


# ── projections over the registry, one provider at a time ────────────────────
# Every projection defaults to AWS: the maps it feeds (CHECK_SEVERITY, FINDING_DETAIL,
# the IAM ledger) are the AWS scanner's, and a check registered for another cloud
# appearing in them would change an AWS report.
def for_provider(provider: str = "aws") -> Dict[str, CheckDef]:
    """The registered checks of one provider, in declaration order."""
    _rules(provider)
    return {k: v for k, v in REGISTRY.items() if v.provider == provider}


def severities(provider: str = "aws") -> Dict[str, str]:
    return {k: v.severity for k, v in for_provider(provider).items()}


def compliance(provider: str = "aws") -> Dict[str, Dict[str, str]]:
    return {k: dict(v.compliance) for k, v in for_provider(provider).items()}


def remediation(provider: str = "aws") -> Dict[str, str]:
    return {k: v.remediation for k, v in for_provider(provider).items()}


def detail(provider: str = "aws") -> Dict[str, dict]:
    return {k: v.as_detail() for k, v in for_provider(provider).items()}


def permissions(provider: str = "aws") -> Dict[str, Tuple[Perm, ...]]:
    return {k: v.permissions for k, v in for_provider(provider).items() if v.permissions}


# ── merges, each refusing to shadow an existing entry ────────────────────────
def _merge(target: dict, source: Mapping, what: str) -> None:
    clash = sorted(set(target) & set(source))
    if clash:
        raise ValueError(
            f"registered check id(s) {clash} already exist in {what}. A registry merge "
            f"bypasses the duplicate-key ratchet, which only sees dict literals — so "
            f"the collision is refused here instead")
    target.update(source)


def merge_maps(check_severity: dict, compliance_map: dict,
               remediation_map: dict) -> None:
    """Project the AWS registrations into aws_live_scanner's three maps."""
    _merge(check_severity, severities("aws"), "CHECK_SEVERITY")
    _merge(compliance_map, compliance("aws"), "COMPLIANCE_MAP")
    _merge(remediation_map, remediation("aws"), "REMEDIATION_MAP")


def merge_detail(finding_detail: dict) -> None:
    _merge(finding_detail, detail("aws"), "FINDING_DETAIL")


def merge_requirements(requirements: dict, factory) -> None:
    """Project the AWS registrations into aws_perm_ledger's REQUIREMENTS (an IAM
    ledger: another cloud's grants have no place in it).

    ``factory(action, why)`` builds that module's Requirement, so this module stays
    free of any import of the modules it feeds."""
    built = {k: tuple(factory(p.action, p.why) for p in perms)
             for k, perms in permissions("aws").items()}
    _merge(requirements, built, "REQUIREMENTS")
