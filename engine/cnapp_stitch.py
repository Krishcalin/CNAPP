#!/usr/bin/env python3
"""cnapp_stitch.py — the cross-cloud stitcher (Phase 2 of docs/MULTICLOUD_ROADMAP.md, §7:
"Cross-cloud attack paths: the differentiator").

Every cloud scan stores its own graph, and each one stops at its own edge: an AWS role that
trusts an Entra tenant, a Google workload identity pool that trusts an AWS account, a
managed identity that trusts a GitHub repository. This module is the pure function that
unions a workspace's graphs and draws the edges no single scan can draw: from whatever can
MINT a token (a token source) to whatever ACCEPTS it (a federation trust).

THE RULES, which are the same for every pair of clouds:

1. ONLY A TRUST THE CLOUD SIDE STATES DRAWS AN EDGE (decision #6). A trust is read from the
   accepting side: a role's trust policy, a federated identity credential, a workload
   identity pool provider. What the minting side says about itself (a pod annotation, a
   workflow file) is never the evidence.
2. EXACT IS PROVEN. A trust that names an issuer and an exact subject, matched to a scanned
   identity with that issuer and that subject, is an unconditioned edge.
3. WHAT IS NOT EVALUATED IS A CONDITION, NEVER A NO AND NEVER A YES. An attribute condition
   written in CEL, a trust condition on a claim this module does not model, a Deny statement
   beside the Allow: the edge is drawn CONDITIONED and says why.
4. AN ISSUER NOBODY CONNECTED IS AN OPEN TRUST BOUNDARY. A trust naming a tenant, an account
   or a cluster this workspace has not scanned is recorded as "not established". No path is
   invented through it, and it is never read as clean.
5. A PUBLIC ISSUER IS A SHARED NODE. GitHub Actions, GitLab CI and the like mint tokens for
   every tenant they have. Each (issuer, subject pattern) a trust names is ONE node, shared
   by every cloud that trusts it, so "this repository's workflow reaches admin in AWS and
   in Google Cloud" is one node with two ways out, and the cut that severs both is that
   node. A trust that admits ANY subject of a public issuer is internet-exposed: anyone can
   mint such a token. A trust pinned to a subject is not: that node starts no path, and is
   reported with what it reaches. A trust pinned by a test this module does not evaluate
   (a provider's attribute condition, a subject scoped to one repository whose pattern was
   not recorded) draws NO edge from "any tenant": it is an open boundary, because calling
   the recommended configuration an internet path would be a false alarm.
6. NEVER ACROSS WORKSPACES (decision #15). The caller passes one workspace's graphs; this
   module holds no way to ask for more.

AN AUDIENCE IS NOT A NARROWING, except where the minting side cannot choose it. A GitHub
workflow, an Azure workload and a Google service account each ask for the audience they
want, so a trust's audience test admits whoever the subject test admits. Two exceptions,
both drawn conditioned: a Kubernetes pod presents only the audiences its projected tokens
were given (decided per pod for Azure by ``engine/cnapp_join``; not evaluated for the other
clouds yet), and Google's ``azp`` names the client, not a requested audience.

The Kubernetes ServiceAccount -> Azure managed identity edge stays in ``engine/cnapp_join``
(it carries the per-pod audience decision); this module calls it and stitches the rest.

ONE JOIN IS NOT A TRUST: a cluster's node and the cloud instance it runs on
(``stitch_nodes``). It is an equality on the instance the node's own ``spec.providerID``
names, drawn only when the union holds that instance, so the instance's identity is
reachable from the pods on the node. A node whose instance nothing connected holds is a
row with the reason, never an edge.

Pure: stdlib + the graph engines, no I/O, no SDK.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from engine import (aws_crossaccount, aws_deepplane, cnapp_correlate as C, cnapp_endpoints,
                    cnapp_estate, cnapp_join, cnapp_kinds)
from engine.aws_graph import SecurityGraph

INTERNET = "internet"
#: One node per (issuer, subject pattern) a trust names: a token holder outside the scanned
#: estate (a CI workflow), or "any identity of this issuer".
K_SUBJECT = "FederatedSubject"
ANY = "*"

#: Shared multi-tenant token issuers: anyone can become a tenant and mint a token, so a
#: trust that admits ANY subject of one admits the internet. Keyed by the exact issuer
#: (host and path): an enterprise's own issuer under one of these hosts is that
#: enterprise's, not shared. The same hosts the AWS scanner (IAMPE-23) and the GCP graph
#: (GCP-PATH-05) call shared; tests/test_cnapp_stitch.py holds the three lists together.
PUBLIC_ISSUERS: Dict[str, str] = {
    "token.actions.githubusercontent.com": "GitHub Actions",
    "gitlab.com": "GitLab CI",
    "app.terraform.io": "Terraform Cloud",
    "vstoken.dev.azure.com": "Azure DevOps",
    "api.bitbucket.org": "Bitbucket",
    "bitbucket.org": "Bitbucket",
    "accounts.google.com": "Google accounts",
}
GOOGLE = "accounts.google.com"

BASIS_AZURE = "azure-federated-credential"
BASIS_GCP = "gcp-workload-identity-provider"
BASIS_AWS = "aws-role-trust"
#: the basis ``cnapp_join`` writes on the Kubernetes -> Azure edge
BASIS_K8S_AZURE = "azure-workload-identity"
BASIS_GKE = "gke-workload-identity"

_GUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
#: The host of an Entra v1 token's issuer (the host, then the tenant id as the path). The
#: China cloud's v1 host is not verified from a source here, so it is not matched: a trust
#: naming it stays an open boundary, which is the safe side.
_ENTRA_V1_HOSTS = ("sts.windows.net",)


def _entra_login_hosts() -> Set[str]:
    """The Entra authority hosts of every registered Azure environment: a v2 token's issuer
    is that host, then ``/<tenant>/v2.0``. Read from the endpoint registry, never re-listed."""
    hosts: Set[str] = set()
    for name in cnapp_endpoints.names("azure"):
        for h in cnapp_endpoints.get("azure", name).token:
            hosts.add(str(h).lower())
    return hosts


def issuer_key(issuer) -> str:
    """The form two sides of a trust are compared in: lower-case, no scheme, no trailing
    slash. An Entra tenant's v1 and v2 issuers both become ``entra:<tenant>``, because one
    workload identity mints either. An identifier this module compares, never a host it
    calls."""
    s = str(issuer or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.rstrip("/")
    host, _, path = s.partition("/")
    parts = [p for p in path.split("/") if p]
    if parts and _GUID.match(parts[0]):
        if host in _ENTRA_V1_HOSTS and len(parts) == 1:
            return f"entra:{parts[0]}"
        if parts[1:] == ["v2.0"] and host in _entra_login_hosts():
            return f"entra:{parts[0]}"
    return s


def _issuer_label(issuer: str) -> str:
    if issuer in PUBLIC_ISSUERS:
        return PUBLIC_ISSUERS[issuer]
    if issuer.startswith("entra:"):
        return f"Entra tenant {issuer[6:]}"
    if issuer.startswith("aws:"):
        return f"AWS account {issuer[4:]}"
    return issuer


# ── what an AWS role's trust policy says (the opt-in facts the AWS scan records) ──────
_WEB_IDENTITY = "sts:assumerolewithwebidentity"


def like(value: str, pattern: str) -> bool:
    """AWS ``StringLike``: ``*`` is any run of characters, ``?`` is any one, and every
    other character is itself. Case-sensitive. Not ``fnmatch``, whose ``[...]`` is a
    character class AWS does not have (review 2026-11-17, #11)."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.S) is not None


def _op_base(op: str) -> Tuple[str, bool]:
    """(the operator without its set qualifier and IfExists suffix, is it negated)."""
    o = str(op or "").lower()
    if ":" in o:
        o = o.split(":", 1)[1]
    if o.endswith("ifexists"):
        o = o[:-len("ifexists")]
    return o, ("notequals" in o or "notlike" in o or o.startswith("not"))


def aws_trust_facts(statements: Sequence[Mapping]) -> List[dict]:
    """The OIDC federation trusts in a role's parsed trust policy
    (``aws_live_scanner.parse_trust_policy``), as plain records the stitcher reads off the
    role's node: ``{issuer, subjects, patterns, other_conditions}``.

    ONE RECORD PER (Allow statement, federated principal), read the way AWS evaluates it:

    * ``subjects`` are the values a ``StringEquals`` on ``<issuer>:sub`` admits, and
      ``patterns`` those of a ``StringLike``. Neither present means the statement tests no
      subject: it admits ANY subject of the issuer.
    * TESTS IN ONE STATEMENT ARE ANDed (values within one test are ORed). A ``StringEquals``
      beside a ``StringLike`` admits only the exact subjects the pattern also matches; if
      none does, the statement admits nobody and yields no record (review #5).
    * ``other_conditions`` names what else the statement tests and this module does not
      evaluate, so the edge is drawn conditioned: another claim, a global key, a
      ``NotAction``. A subject test in a form not read here (negated, case-insensitive, a
      second ``StringLike``) is named there too and sets ``subject_unevaluated``: the
      statement is pinned to someone, by a test nobody evaluated.
    * An audience test (``:aud``) is not a narrowing, for every issuer but Google's (the
      module docstring says why).
    * A statement whose actions cannot cover ``sts:AssumeRoleWithWebIdentity`` is not a
      web-identity trust. An action is a ``StringLike`` pattern (``sts:AssumeRole*``).
    * ANY Deny statement in the policy makes every record conditioned. Deny wins, a Deny
      on ``Principal: "*"`` or through ``NotPrincipal`` covers a federated caller as much
      as one naming the provider, and its test is not evaluated here (review #1).
    * A SAML or Cognito principal is not an OIDC workload trust and yields no record."""
    out: List[dict] = []
    stmts = [st for st in statements or () if isinstance(st, Mapping)]
    deny = any(st.get("effect") == "Deny" for st in stmts)
    for st in stmts:
        if st.get("effect") != "Allow" or not st.get("federated"):
            continue
        actions = {str(a).lower() for a in (st.get("actions") or ())}
        not_action = bool(st.get("not_action"))
        if not not_action and actions and not any(like(_WEB_IDENTITY, a) for a in actions):
            continue
        cond = st.get("condition") if isinstance(st.get("condition"), Mapping) else {}
        for fed in st.get("federated") or ():
            fed = str(fed)
            if ":saml-provider/" in fed or fed == "cognito-identity.amazonaws.com":
                continue
            raw = fed.split("oidc-provider/", 1)[1] if "oidc-provider/" in fed else fed
            issuer = issuer_key(raw)
            if not issuer:
                continue
            prefix = raw.lower().rstrip("/")
            equals: List[Set[str]] = []
            likes: List[List[str]] = []
            other: Set[str] = set()
            unevaluated_subject = False
            for op, block in cond.items():
                if not isinstance(block, Mapping):
                    continue
                base, negated = _op_base(op)
                for key, val in block.items():
                    k = str(key).lower()
                    vals = [str(v) for v in (val if isinstance(val, list) else [val])]
                    claim = k[len(prefix) + 1:] if k.startswith(prefix + ":") else (
                        k.rsplit(":", 1)[1] if k.rstrip("/").startswith(prefix) else None)
                    if claim == "sub" and not negated and base == "stringequals":
                        equals.append(set(vals))
                    elif claim == "sub" and not negated and base == "stringlike":
                        likes.append(vals)
                    elif claim == "sub":
                        other.add(str(key))
                        unevaluated_subject = True
                    elif claim == "aud" and not negated and issuer != GOOGLE \
                            and base in ("stringequals", "stringlike"):
                        continue
                    else:
                        other.add(str(key))
            subjects: Set[str] = set()
            patterns: List[str] = []
            if equals:
                subjects = set.intersection(*equals)
                for pats in likes:
                    subjects = {x for x in subjects if any(like(x, p) for p in pats)}
                if not subjects:
                    continue                      # the tests contradict: nobody is admitted
            elif likes:
                patterns = sorted(set(likes[0]))
                if len(likes) > 1:
                    other.add("more than one StringLike test on the subject")
                    unevaluated_subject = True
            if not_action:
                other.add("NotAction")
            if deny:
                other.add("a Deny statement in the trust policy")
            row = {"issuer": issuer, "subjects": sorted(subjects), "patterns": patterns,
                   "other_conditions": sorted(other)}
            if unevaluated_subject:
                row["subject_unevaluated"] = True
            out.append(row)
    return out


# ── the two sides ─────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class TokenSource:
    """A scanned identity that can present a token: this issuer, this subject."""
    holder: str
    issuer: str
    subject: str
    provider: str


@dataclass(frozen=True)
class Trust:
    """One statement, read from the accepting side, of whose tokens ``target`` accepts."""
    target: str
    issuer: str
    provider: str
    basis: str
    name: str = ""
    subjects: Tuple[str, ...] = ()
    patterns: Tuple[str, ...] = ()
    #: the trust admits every subject of the issuer (it tests none)
    any_subject: bool = False
    #: a narrowing the stitcher does not evaluate; non-empty makes every edge conditioned
    unevaluated: str = ""
    #: the unevaluated narrowing tests WHO the token is for (an attribute condition, a
    #: subject scoped to one repository). On a public issuer such a trust is pinned to
    #: someone, not open to every tenant, so it draws no edge from "any tenant".
    pinned: bool = False
    #: why this trust cannot be stitched at all (recorded as an open boundary)
    unsupported: str = ""


@dataclass(frozen=True)
class FederationEdge:
    """One stitched cross-cloud trust, for the evidence and the report."""
    source: str
    target: str
    issuer: str
    subject: str
    basis: str
    name: str = ""
    conditioned: bool = False
    condition: str = ""

    def to_dict(self) -> dict:
        d = {"source": self.source, "target": self.target, "issuer": self.issuer,
             "subject": self.subject, "basis": self.basis, "conditioned": self.conditioned}
        if self.name:
            d["name"] = self.name
        if self.condition:
            d["condition"] = self.condition
        return d


@dataclass(frozen=True)
class OpenBoundary:
    """A trust nothing scanned can be matched to: NOT ESTABLISHED, never clean."""
    target: str
    issuer: str
    subject: str
    basis: str
    reason: str
    name: str = ""

    def to_dict(self) -> dict:
        d = {"target": self.target, "issuer": self.issuer, "subject": self.subject,
             "basis": self.basis, "reason": self.reason}
        if self.name:
            d["name"] = self.name
        return d


def _props(n: Mapping) -> Mapping:
    return n.get("props") or {}


def _low(v) -> str:
    return str(v or "").strip().lower()


def token_sources(g: SecurityGraph) -> List[TokenSource]:
    """Every scanned identity whose issuer and subject the graph states. An identity the
    scan could not place (a cluster whose issuer was not read, an Azure identity whose
    tenant is not on the node) is not a source: it draws no generic edge."""
    out: List[TokenSource] = []
    for n in g.nodes("KubeServiceAccount"):
        p = _props(n)
        if p.get("cluster_issuer") and p.get("wi_subject"):
            out.append(TokenSource(n["id"], issuer_key(p["cluster_issuer"]),
                                   str(p["wi_subject"]), "kubernetes"))
    for kind in ("AzureManagedIdentity", "EntraServicePrincipal"):
        for n in g.nodes(kind):
            p = _props(n)
            tenant, pid = _low(p.get("tenant_id")), _low(p.get("principal_id"))
            if _GUID.match(tenant) and pid:
                out.append(TokenSource(n["id"], f"entra:{tenant}", pid, "azure"))
    for n in g.nodes("GcpServiceAccount"):
        uid = str(_props(n).get("unique_id") or "").strip()
        if uid:
            out.append(TokenSource(n["id"], GOOGLE, uid, "gcp"))
    return sorted(out, key=lambda s: (s.issuer, s.subject, s.holder))


def _is_any_pattern(pattern: str) -> bool:
    return bool(pattern) and set(pattern) <= {"*", "?"} and "*" in pattern


def _tenant_wild(pattern: str) -> bool:
    """Does a subject pattern on a shared issuer leave the TENANT open? Subjects there are
    ``<claim>:<tenant>/<project>...`` (GitHub ``repo:org/repo:ref...``, GitLab
    ``project_path:group/project:...``), so a wildcard in the claim key or in the first
    component after it admits any tenant: ``repo:*`` is every repository on GitHub. A
    wildcard later (``repo:acme/*``) is one tenant's, and is not (review #3). The same
    reading as the AWS scanner's ``_oidc_sub_scope``, on the pattern itself."""
    head, sep, body = pattern.partition(":")
    if any(c in head for c in "*?"):
        return True
    first = re.split(r"[:/]", body if sep else head, 1)[0]
    return any(c in first for c in "*?")


def _mappings(value) -> List[Mapping]:
    """The mapping entries of a stored list prop; anything else is not a record. A stored
    graph is data from a database: one malformed node must not take the estate down."""
    return [x for x in value if isinstance(x, Mapping)] if isinstance(value, (list, tuple)) \
        else []


def trusts(g: SecurityGraph) -> List[Trust]:
    """Every federation trust the union states, read from the accepting side."""
    out: List[Trust] = []
    # Azure: a federated identity credential on a managed identity or an app registration.
    for n in g.nodes():
        for t in _mappings(_props(n).get("federated_subjects")):
            issuer, subject = issuer_key(t.get("issuer")), str(t.get("subject") or "")
            if issuer and subject:
                out.append(Trust(target=n["id"], issuer=issuer, provider="azure",
                                 basis=BASIS_AZURE, name=str(t.get("fic_name") or ""),
                                 subjects=(subject,)))
    # Google Cloud: a workload identity pool provider. It admits every subject of its
    # issuer that passes its attribute condition; who may then act as what is on the
    # provider's own edges (the pool's bindings), drawn by the GCP graph.
    for n in g.nodes("GcpWorkloadIdentityProvider"):
        p = _props(n)
        ptype = str(p.get("provider_type") or "")
        if not ptype or p.get("active") is False:
            continue
        name = str(p.get("name") or "")
        cond = str(p.get("attribute_condition") or "").strip()
        uneval = (f"the provider's attribute condition ({cond[:80]}) is not evaluated"
                  if cond else "")
        if ptype == "aws" and p.get("aws_account"):
            out.append(Trust(target=n["id"], issuer=f"aws:{p['aws_account']}",
                             provider="gcp", basis=BASIS_GCP, name=name, any_subject=True,
                             unevaluated=uneval, pinned=bool(cond)))
        elif ptype == "oidc" and issuer_key(p.get("issuer")):
            out.append(Trust(target=n["id"], issuer=issuer_key(p.get("issuer")),
                             provider="gcp", basis=BASIS_GCP, name=name, any_subject=True,
                             unevaluated=uneval, pinned=bool(cond)))
        else:
            out.append(Trust(target=n["id"], issuer=issuer_key(p.get("issuer")) or ptype,
                             provider="gcp", basis=BASIS_GCP, name=name,
                             unsupported=f"a {ptype} provider is not stitched"))
    # Google Cloud: GKE Workload Identity. A binding on a service account names one
    # Kubernetes ServiceAccount of the project's workload pool; the GCP graph states it
    # once per cluster of that pool it holds, with that cluster's issuer (gcp_graph).
    for n in g.nodes():
        for t in _mappings(_props(n).get("gke_trusts")):
            pool = str(t.get("pool") or "")
            name = f"{pool} {t.get('cluster') or ''}".strip()
            if t.get("unsupported"):
                out.append(Trust(target=n["id"], issuer=f"gke-pool:{pool}", provider="gcp",
                                 basis=BASIS_GKE, name=name,
                                 subjects=((str(t["subject"]),) if t.get("subject") else ()),
                                 unsupported=str(t["unsupported"])))
                continue
            issuer, subject = issuer_key(t.get("issuer")), str(t.get("subject") or "")
            if issuer and subject:
                out.append(Trust(target=n["id"], issuer=issuer, provider="gcp",
                                 basis=BASIS_GKE, name=name, subjects=(subject,),
                                 unevaluated=str(t.get("unevaluated") or "")))
    # AWS: a role's trust policy. The exact subjects are on the role's node when the scan
    # recorded them (--federation-facts); otherwise only the trusts IAMPE-23 flagged are in
    # the graph, classed by how wide their subject test is.
    with_facts: Set[str] = set()
    for n in g.nodes("IAMRole"):
        facts = _props(n).get("federated_trusts")
        if facts is None:
            continue
        with_facts.add(n["id"])
        if not isinstance(facts, (list, tuple)) or len(_mappings(facts)) != len(facts):
            out.append(Trust(target=n["id"], issuer="", provider="aws", basis=BASIS_AWS,
                             name="trust policy",
                             unsupported="the role's recorded federation facts are not "
                                         "readable"))
            continue
        for f in facts:
            other = [str(x) for x in f.get("other_conditions") or ()]
            pats = tuple(str(x) for x in f.get("patterns") or ())
            subs = tuple(str(x) for x in f.get("subjects") or ())
            out.append(Trust(
                target=n["id"], issuer=str(f.get("issuer") or ""), provider="aws",
                basis=BASIS_AWS, name="trust policy", subjects=subs,
                patterns=tuple(x for x in pats if not _is_any_pattern(x)),
                any_subject=(not subs and not pats) or any(_is_any_pattern(x) for x in pats),
                unevaluated=("the trust policy also tests " + ", ".join(other)
                             + ", which is not evaluated") if other else "",
                pinned=bool(f.get("subject_unevaluated"))))
    for e in g.edges("FEDERATED_CAN_ASSUME"):
        if e["dst"] in with_facts:
            continue
        issuer = issuer_key(_props(g.node(e["src"]) or {}).get("provider"))
        scope = str(e["props"].get("sub_scope") or "")
        if not issuer or scope not in ("open", "org-wildcard", "branch-wildcard"):
            continue
        # Without the facts only a class is known. "open" says the statement has no
        # positive subject test; it does not say the statement has no OTHER test (a source
        # address, a negated subject, a Deny beside it). The edge states only that some
        # condition exists, so an "open" trust carrying one is conditioned (review #2):
        # it may be the audience test every such trust has, and it may not.
        if scope == "open":
            uneval = ("the trust carries a condition, and whether it narrows who is "
                      "admitted is recorded only by a scan run with --federation-facts"
                      if e["props"].get("has_condition") else "")
        else:
            uneval = ("the trust's subject test wildcards "
                      + ("the organisation or repository" if scope == "org-wildcard"
                         else "the branch or environment of one repository")
                      + "; the exact pattern is recorded only by a scan run with "
                        "--federation-facts")
        out.append(Trust(target=e["dst"], issuer=issuer, provider="aws", basis=BASIS_AWS,
                         name="trust policy", any_subject=True, unevaluated=uneval,
                         pinned=scope == "branch-wildcard"))
    return sorted(out, key=lambda t: (t.target, t.issuer, t.subjects, t.patterns, t.name))


#: What a shared subject node stands for. The kind is part of the node's id: a trust that
#: names the LITERAL subject "*" (``StringEquals`` does not expand it) must never land on
#: the node that means "any subject", and an exact subject containing a wildcard character
#: is not the pattern of the same text (review #8).
SUBJECT_ANY, SUBJECT_EXACT, SUBJECT_PATTERN = "any", "exact", "pattern"


def subject_node(issuer: str, subject: str, kind: str = "") -> str:
    """The shared node for one (issuer, subject). ``kind`` defaults to "any" for ``ANY`` and
    to "exact" otherwise; pass ``SUBJECT_PATTERN`` for a pattern, and ``SUBJECT_EXACT`` for
    an exact subject that happens to be ``*``."""
    kind = kind or (SUBJECT_ANY if subject == ANY else SUBJECT_EXACT)
    return f"ow:federation:subject:{issuer}:{kind}:{subject}"


@dataclass
class Stitch:
    edges: List[FederationEdge]
    boundaries: List[OpenBoundary]
    #: the FederatedSubject nodes this stitch created
    subjects: List[str]


_K8S_AUDIENCE = ("whether a pod running as this service account projects a token with an "
                 "audience the trust accepts is not evaluated")


def stitch(g: SecurityGraph, *, aws_accounts: Iterable[str] = (),
           already: Iterable[Tuple[str, str]] = ()) -> Stitch:
    """Draw the federation edges on the union ``g`` and return them as evidence, with the
    trusts nothing scanned could be matched to. ``aws_accounts`` are the AWS accounts whose
    graphs are in the union; ``already`` are the ``(target, trust name)`` pairs another
    stitcher has drawn (``cnapp_join``'s Kubernetes -> Azure edges), which are not drawn or
    reported twice. Only the union is edited: a scope's stored graph is never touched."""
    aws_accounts = set(aws_accounts)
    done = set(already)
    sources = token_sources(g)
    by_issuer: Dict[str, List[TokenSource]] = {}
    for s in sources:
        by_issuer.setdefault(s.issuer, []).append(s)
    # which connected clusters claim each Kubernetes issuer (a claim, not a proof: R-53)
    claims: Dict[str, List[str]] = {}
    for n in g.nodes("KubeAdminCapability"):
        p = _props(n)
        if p.get("issuer"):
            claims.setdefault(issuer_key(p["issuer"]), []).append(
                str(p.get("cluster_uid") or n["id"]))

    links: Dict[Tuple[str, str], Tuple[Trust, str, List[str]]] = {}
    boundaries: List[OpenBoundary] = []
    created: Set[str] = set()
    exposed: Set[str] = set()

    def link(src: str, t: Trust, subject: str, conds: Sequence[str]) -> None:
        conds = [c for c in conds if c]
        key = (src, t.target)
        if key in links and not links[key][2]:
            return                                    # an unconditioned trust wins
        if key not in links or not conds:
            links[key] = (t, subject, list(conds))

    def boundary(t: Trust, subject: str, reason: str) -> None:
        boundaries.append(OpenBoundary(target=t.target, issuer=t.issuer, subject=subject,
                                       basis=t.basis, reason=reason, name=t.name))

    def node_for(issuer: str, subject: str, kind: str, *, public: bool) -> str:
        nid = subject_node(issuer, subject, kind)
        label = _issuer_label(issuer)
        what = (subject if kind != SUBJECT_ANY else
                "any tenant's token" if public else "any identity")
        g.add_node(nid, K_SUBJECT, issuer=issuer, subject=subject, subject_kind=kind,
                   public=public, name=f"{label}: {what}")
        created.add(nid)
        return nid

    def any_tenant(issuer: str) -> str:
        nid = node_for(issuer, ANY, SUBJECT_ANY, public=True)
        exposed.add(nid)
        return nid

    def source_conditions(s: TokenSource, t: Optional[Trust] = None) -> List[str]:
        if s.provider != "kubernetes":
            return []
        # GKE exchanges the pod's token itself, for the pool's own audience: there is no
        # audience for a workload to choose, so that condition does not apply to it.
        out = [] if t is not None and t.basis == BASIS_GKE else [_K8S_AUDIENCE]
        holders = sorted(set(claims.get(s.issuer, ())))
        if len(holders) > 1:
            out.append(f"{len(holders)} connected clusters ({', '.join(holders)}) claim "
                       f"this OpenID issuer, and the cloud accepts the signing keys of "
                       f"only one")
        return out

    def same(issuer: str, a: str, b: str) -> bool:
        return a.lower() == b.lower() if issuer.startswith("entra:") else a == b

    def unconnected(t: Trust) -> str:
        return (f"no connected scope holds {_issuer_label(t.issuer)}, so who can present "
                f"its tokens is not established")

    pattern_trusts: List[Tuple[Trust, str]] = []
    for t in trusts(g):
        if (t.target, t.name) in done and t.basis == BASIS_AZURE:
            continue
        if t.unsupported:
            boundary(t, t.subjects[0] if t.subjects else ANY, t.unsupported)
            continue
        base = [t.unevaluated]
        public = t.issuer in PUBLIC_ISSUERS
        # A Kubernetes ServiceAccount into an Azure MANAGED IDENTITY is cnapp_join's edge
        # (it decides the audience per pod), so it is not drawn here as well. A credential
        # on an app registration's service principal is nobody else's: it is drawn here
        # (review #4).
        owned = (t.basis == BASIS_AZURE
                 and (g.node(t.target) or {}).get("kind") == "AzureManagedIdentity")
        every = by_issuer.get(t.issuer, ())
        srcs = [s for s in every if not (owned and s.provider == "kubernetes")]
        left = [s for s in every if owned and s.provider == "kubernetes"]
        if t.issuer.startswith("aws:"):
            account = t.issuer[4:]
            if account in aws_accounts:
                link(_aws_anchor(g, account), t, ANY, base)
            else:
                boundary(t, ANY, f"AWS account {account} is not connected in this "
                                 f"workspace, so which of its principals can present a "
                                 f"token is not established")
            continue
        for subject in t.subjects:
            hits = [s for s in srcs if same(t.issuer, s.subject, subject)]
            for s in hits:
                link(s.holder, t, subject, base + source_conditions(s, t))
            if hits:
                continue
            if any(s.subject == subject for s in left):
                # cnapp_join compares the credential's issuer with the cluster's as
                # written; this module compares them normalised. They disagree here.
                boundary(t, subject, "a connected ServiceAccount has this subject, but the "
                                     "credential's issuer is not written exactly as the "
                                     "cluster states its own (a trailing slash or a "
                                     "letter's case differs), so whether the cloud accepts "
                                     "its tokens is not established")
            elif public:
                link(node_for(t.issuer, subject, SUBJECT_EXACT, public=True), t, subject,
                     base)
            elif by_issuer.get(t.issuer):
                boundary(t, subject, f"no scanned identity of {_issuer_label(t.issuer)} "
                                     f"has this subject")
            else:
                boundary(t, subject, unconnected(t))
        for pattern in t.patterns:
            hits = [s for s in srcs if like(s.subject, pattern)]
            for s in hits:
                link(s.holder, t, s.subject, base + source_conditions(s))
            if public and _tenant_wild(pattern):
                # the tenant itself is wildcarded: any tenant of the issuer can hold a
                # subject this pattern admits
                link(any_tenant(t.issuer), t, pattern, base)
            elif public:
                link(node_for(t.issuer, pattern, SUBJECT_PATTERN, public=True), t, pattern,
                     base)
                pattern_trusts.append((t, pattern))
            elif not hits:
                boundary(t, pattern, unconnected(t) if not by_issuer.get(t.issuer) else
                         f"no scanned identity of {_issuer_label(t.issuer)} matches this "
                         f"subject pattern")
        if t.any_subject:
            if public and t.pinned:
                # Pinned to someone by a test this module does not evaluate: not "any
                # tenant", so no edge from that node and no internet path. Who it does
                # admit is not established, and it is said so.
                boundary(t, ANY, f"{t.unevaluated}, so which of "
                                 f"{_issuer_label(t.issuer)}'s tenants it admits is not "
                                 f"established")
            elif public:
                link(any_tenant(t.issuer), t, ANY, base)
            elif srcs:
                nid = node_for(t.issuer, ANY, SUBJECT_ANY, public=False)
                for s in srcs:
                    conds = source_conditions(s)
                    g.add_edge(s.holder, nid, "CAN_ASSUME", conditioned=bool(conds),
                               basis="token-issuer",
                               **({"condition": "; ".join(conds)} if conds else {}))
                link(nid, t, ANY, base)
            else:
                boundary(t, ANY, unconnected(t))

    # An exact subject one cloud trusts is also admitted by a pattern another cloud trusts
    # on the same issuer: that is provable from the two strings, so it is one more way out
    # of the exact subject's node.
    for t, pattern in pattern_trusts:
        for nid in sorted(created):
            p = _props(g.node(nid) or {})
            if p.get("issuer") == t.issuer and p.get("subject_kind") == SUBJECT_EXACT \
                    and like(str(p.get("subject")), pattern):
                link(nid, t, str(p.get("subject")), [t.unevaluated])

    edges: List[FederationEdge] = []
    for (src, target), (t, subject, conds) in sorted(links.items()):
        condition = "; ".join(conds)
        g.add_edge(src, target, "CAN_ASSUME", conditioned=bool(condition), basis=t.basis,
                   issuer=t.issuer, trust_name=t.name or None,
                   **({"condition": condition} if condition else {}))
        edges.append(FederationEdge(source=src, target=target, issuer=t.issuer,
                                    subject=subject, basis=t.basis, name=t.name,
                                    conditioned=bool(condition), condition=condition))
    for nid in sorted(exposed):
        g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False,
                   via="any tenant of a shared public issuer can mint this token")
    _open_provider_gates(g, {target for (_s, target) in links}, exposed)
    return Stitch(edges=edges, boundaries=sorted(boundaries, key=lambda b: (
        b.target, b.issuer, b.subject, b.reason)), subjects=sorted(created))


def _aws_anchor(g: SecurityGraph, account: str) -> str:
    """The node every IAM principal of ``account`` reaches: "any principal of this
    account". The same anchor ``aws_crossaccount`` synthesises for a ``:root`` trust, so the
    two stitchers share one node per account."""
    anchor = f"{account}:root-estate"
    if g.node(anchor) is None:
        g.add_node(anchor, "AWSAccount", account=account, estate_anchor=True)
        for n in g.nodes():
            if n["kind"] in aws_crossaccount._GRANTOR_KINDS \
                    and aws_crossaccount._account_of(n["id"]) == account:
                g.add_edge(n["id"], anchor, "CAN_ASSUME", has_condition=False,
                           cross_account_anchor=True)
    return anchor


def _open_provider_gates(g: SecurityGraph, targets: Set[str], exposed: Set[str]) -> None:
    """A Google provider nobody the GCP scan could name comes through draws its edges
    conditioned for that reason alone, and marks them ``gate="provider"``. Once a stitched
    edge states who does come through, that reason is on the stitched edge, so the
    provider's own edge is as certain as its binding. And a provider the GCP scan drew as
    an internet entry is entered through the shared node now, so the two clouds that trust
    one issuer share one node and one cut."""
    for target in sorted(targets):
        if (g.node(target) or {}).get("kind") != "GcpWorkloadIdentityProvider":
            continue
        for e in g.out_edges(target, {"CAN_ASSUME"}):
            if e["props"].get("gate") == "provider":
                g.add_edge(target, e["dst"], "CAN_ASSUME", conditioned=False)
        entered = [s for s in exposed
                   if any(e["dst"] == target and not e["props"].get("conditioned")
                          for e in g.out_edges(s, {"CAN_ASSUME"}))]
        if entered:
            g.remove_edge(INTERNET, target, "EXPOSED_TO")


# ── the shared identity provider: one group, several clouds ───────────────────────────
BASIS_SCIM = "scim-external-id"
BASIS_ASSIGNMENT = "identity-center-assignment"
BASIS_WORKFORCE = "workforce-pool-group"


#: what an evidence row names as the "issuer" of a group join: the service that holds it
_GROUP_ISSUER = {BASIS_SCIM: "identity-center", BASIS_ASSIGNMENT: "identity-center",
                 BASIS_WORKFORCE: "workforce-pool"}


_SSO_ROLE_PATH = ":role/aws-reserved/sso.amazonaws.com/"


def is_sso_role(arn: str, name: str, permission_set: str) -> bool:
    """Is this the role IAM Identity Center provisioned for ``permission_set``? Its name is
    ``AWSReservedSSO_<set name>_<16 hex digits>`` and it lives under the reserved path
    ``/aws-reserved/sso.amazonaws.com/``, where a customer cannot create a role. Both are
    required: a role a customer named ``AWSReservedSSO_Admin_dead`` on the default path
    is not Identity Center's, and matching it would credit a group with a role it does
    not hold (review 2026-11-18, #5). Matched whole, never by prefix: a set named
    ``Admin`` must not match the role of one named ``Admin_ReadOnly``. The path and the
    suffix length are not among roadmap §13's quoted facts; being stricter than reality
    costs an open boundary, never a false reach."""
    return (_SSO_ROLE_PATH in str(arn)
            and re.fullmatch(rf"AWSReservedSSO_{re.escape(permission_set)}_[0-9a-f]{{16}}",
                             str(name)) is not None)


_NO_GROUP = ("no group a connected directory read has this id, so who is in it is not "
             "established. A group's members are read only where the directory is read "
             "(the root scope of an Azure connection) and only for groups that hold an "
             "Azure role or a privileged directory role")


def stitch_groups(g: SecurityGraph, *, aws_accounts: Iterable[str] = ()) -> Stitch:
    """Follow an identity-provider group into AWS and Google Cloud (cross-cloud slice 2).

    An Entra group is provisioned into IAM Identity Center as a group there, and that
    group is assigned permission sets in accounts; Identity Center provisions one role per
    (account, permission set). Two edges:

    * Entra group -> Identity Center group, when one of the Identity Center group's
      EXTERNAL IDS EQUALS THE OBJECT ID of a group a connected directory read. Nothing
      documents that an external id is an object id (roadmap §13: it is Microsoft's
      default mapping, and the customer's to change), so nothing is assumed: the edge is
      the equality of two 128-bit ids, and it is unconditioned for that reason. The
      ``Issuer`` beside the id is never read: its value is not documented.
    * Identity Center group -> the provisioned role in each account it is assigned into.

    ONLY PEOPLE SIGN IN THROUGH IDENTITY CENTER. The Azure graph draws a member's edge
    into the group for users only, so no workload reaches AWS this way.

    An external id no connected directory holds, an assignment into an account that is not
    connected, a provisioned role the account's scan does not show and assignments that
    were not fully read are OPEN BOUNDARIES: said, never a path. A group Identity Center
    holds with no external id at all was created there, not provisioned from an identity
    provider: it is no cross-cloud trust and is not reported.

    ONE GROUP MAY BE SCANNED FROM TWO ACCOUNTS (the management account and a delegated
    administrator). Its nodes are read together: the assignments are the union, and they
    count as read when any one scan read them all."""
    aws_accounts = set(aws_accounts)
    entra = {_low(_props(n).get("principal_id")): n["id"] for n in g.nodes("EntraGroup")
             if _props(n).get("principal_id")}
    roles: Dict[str, List[Tuple[str, str]]] = {}
    for n in g.nodes("IAMRole"):
        acct = aws_crossaccount._account_of(n["id"]) or str(_props(n).get("account") or "")
        roles.setdefault(acct, []).append((str(_props(n).get("name") or ""), n["id"]))
    edges: List[FederationEdge] = []
    boundaries: List[OpenBoundary] = []
    joined: Set[str] = set()

    def edge(src, dst, subject, basis, name=""):
        g.add_edge(src, dst, "CAN_ASSUME", conditioned=False, basis=basis,
                   trust_name=name or None)
        edges.append(FederationEdge(source=src, target=dst, issuer=_GROUP_ISSUER[basis],
                                    subject=subject, basis=basis, name=name))

    def boundary(target, subject, basis, reason, name=""):
        boundaries.append(OpenBoundary(target=target, issuer=_GROUP_ISSUER[basis],
                                       subject=subject, basis=basis, reason=reason,
                                       name=name))

    by_key: Dict[str, List[dict]] = {}
    for n in g.nodes("IdentityCenterGroup"):
        by_key.setdefault(str(_props(n).get("group_key") or n["id"]), []).append(n)
    for key in sorted(by_key):
        # the scan that read every assignment speaks for the group; ids break the tie
        scans = sorted(by_key[key], key=lambda n: (_props(n).get("assignments_read")
                                                   is not True, n["id"]))
        n = scans[0]
        p = _props(n)
        label = str(p.get("name") or n["id"])
        ext: Set[str] = set()
        assignments: Set[Tuple[str, str]] = set()
        for scan in scans:
            sp = _props(scan)
            if isinstance(sp.get("external_ids"), (list, tuple)):
                ext |= {_low(x) for x in sp["external_ids"] if x}
            assignments |= {(str(a.get("account") or ""), str(a.get("permission_set") or ""))
                            for a in _mappings(sp.get("assignments"))}
        hits = [(x, entra[x]) for x in sorted(ext) if x in entra]
        for x, group in hits:
            edge(group, n["id"], x, BASIS_SCIM, label)
            joined.add(group)
        if not hits:
            if ext:
                boundary(n["id"], ", ".join(sorted(ext)), BASIS_SCIM, _NO_GROUP, label)
            continue
        if not any(_props(x).get("assignments_read") is True for x in scans):
            boundary(n["id"], label, BASIS_ASSIGNMENT,
                     "its account assignments were not fully read, so the accounts it "
                     "reaches are not established", label)
        for acct, ps in sorted(assignments):
            if not acct or not ps:
                continue
            if acct not in aws_accounts:
                boundary(n["id"], f"{ps} in {acct}", BASIS_ASSIGNMENT,
                         f"AWS account {acct} is not connected in this workspace, so what "
                         f"permission set {ps} reaches there is not established", label)
                continue
            found = sorted(rid for name, rid in roles.get(acct, ())
                           if is_sso_role(rid, name, ps))
            if not found:
                boundary(n["id"], f"{ps} in {acct}", BASIS_ASSIGNMENT,
                         f"the role Identity Center provisions for permission set {ps} "
                         f"is not in account {acct}'s scan", label)
            for rid in found:
                edge(n["id"], rid, f"{ps} in {acct}", BASIS_ASSIGNMENT, label)
    # Google Cloud: a workforce pool group bound in an allow policy. Its group id is the
    # identity provider's (an Entra object id by default; an e-mail or a name if the
    # customer mapped one), so the same rule applies: joined only when it EQUALS the
    # object id of a group a connected directory read. A group id nothing connected holds
    # is a boundary, but only when it is shaped like an object id: an e-mail address or a
    # name is some other identity provider's group, or another mapping, and is not ours
    # to call unmatched.
    for n in sorted(g.nodes("GcpWorkforceGroup"), key=lambda n: n["id"]):
        p = _props(n)
        gid = _low(p.get("group_id"))
        if gid in entra:
            edge(entra[gid], n["id"], gid, BASIS_WORKFORCE, str(p.get("pool") or ""))
            joined.add(entra[gid])
        elif _GUID.match(gid):
            boundary(n["id"], gid, BASIS_WORKFORCE, _NO_GROUP, str(p.get("pool") or ""))
    return Stitch(edges=edges, boundaries=boundaries, subjects=sorted(joined))


def identity_center_coverage(g: SecurityGraph) -> dict:
    """What the union knows about IAM Identity Center. ``read`` is False when no connected
    account's scan read an instance: then "no group is shared with AWS" was never looked
    at, and the view must say so (review 2026-11-18, #4). ``gaps`` are the reads an
    instance's scan could not finish; they make the view incomplete."""
    instances = sorted(g.nodes("IdentityCenterInstance"), key=lambda n: n["id"])
    gaps: List[str] = []
    for n in instances:
        p = _props(n)
        where = f"account {p.get('account')}"
        gaps += [f"{where}: {x}" for x in (p.get("gaps") if isinstance(p.get("gaps"), list)
                                           else [])]
    return {"read": any(_props(n).get("groups_read") is True for n in instances),
            "instances": len({str(_props(n).get("identity_store")) for n in instances}),
            "gaps": gaps}


# ── a connected cluster and the managed cluster it is ────────────────────────────────
def cluster_links(g: SecurityGraph) -> List[dict]:
    """Which connected Kubernetes cluster is which cloud-managed cluster. The join is an
    EQUALITY: the OpenID issuer the cluster states for itself equals the one the cloud's
    own record of a managed cluster gives. Only Google Cloud's record states one today
    (``gcp_graph.gke_issuer``), so only GKE clusters are named; a cluster with no row here
    is not thereby self-managed. ``autopilot`` is the cloud's statement, never inferred
    from the cluster."""
    managed: Dict[str, Mapping] = {}
    for n in g.nodes("GkeCluster"):
        key = issuer_key(_props(n).get("oidc_issuer"))
        if key:
            managed[key] = n
    rows = []
    for n in g.nodes("KubeAdminCapability"):
        p = _props(n)
        hit = managed.get(issuer_key(p.get("issuer"))) if p.get("issuer") else None
        if hit is None:
            continue
        hp = _props(hit)
        rows.append({"cluster_uid": str(p.get("cluster_uid") or ""),
                     "cluster_scope": str(p.get("scope") or ""),
                     "claimed_distro": str(p.get("distro") or ""),
                     "cloud_node": hit["id"], "provider": "gcp", "kind": "GkeCluster",
                     "name": str(hp.get("name") or ""),
                     "autopilot": hp.get("autopilot") is True,
                     "workload_pool": str(hp.get("workload_pool") or ""),
                     "basis": "the cluster's OpenID issuer equals the one its Google Cloud "
                              "record gives"})
    return sorted(rows, key=lambda r: (r["cluster_scope"], r["cloud_node"]))


# ── a cluster's node and the cloud instance it is ─────────────────────────────────────
#: the basis of the KubeNode -> instance edge: the node's own ``spec.providerID``
BASIS_NODE = "kubernetes-provider-id"
_GCE_NODE = re.compile(
    r"^//compute\.googleapis\.com/projects/([^/]+)/zones/([^/]+)/instances/([^/]+)$")
_INSTANCE_ARN = ":instance/"
#: how a node row ended: joined to an instance; a verified shape whose instance no
#: connected scope's graph holds; not an instance at all; or a shape that names none
NODE_JOINED, NODE_UNRESOLVED, NODE_NO_INSTANCE, NODE_UNDETERMINED = (
    "joined", "unresolved", "no_instance", "undetermined")
_NODE_IDENTITY_EDGES = frozenset({"HAS_ROLE", "HAS_INSTANCE_PROFILE"})


def _instance_index(g: SecurityGraph):
    """The instances the union holds, keyed the way a ``spec.providerID`` names them, and
    the Azure subscriptions and Google Cloud projects that are connected."""
    ec2: Dict[str, List[str]] = {}
    for n in g.nodes("EC2Instance"):
        iid = str(_props(n).get("instance_id") or "")
        if not iid and _INSTANCE_ARN in n["id"]:
            iid = n["id"].rsplit(_INSTANCE_ARN, 1)[1]
        if iid:
            ec2.setdefault(iid, []).append(n["id"])
    vms = {n["id"].lower(): n["id"] for n in g.nodes("AzureVM")}
    subs: Set[str] = set()
    # a project is named by its number in a scope and by its id in most resource names:
    # each connected project's two names, so either one finds it
    names: Dict[str, Set[str]] = {}
    for n in g.nodes("AdminCapability"):
        scope = str(_props(n).get("scope") or "")
        if scope.startswith("azure.sub."):
            subs.add(scope[len("azure.sub."):].lower())
        elif scope.startswith("gcp.project."):
            both = {scope[len("gcp.project."):], str(_props(n).get("project_id") or "")} - {""}
            for name in both:
                names.setdefault(name, set()).update(both)
    gce: Dict[Tuple[str, str, str], List[str]] = {}
    for n in g.nodes("GceInstance"):
        m = _GCE_NODE.match(n["id"])
        if m:
            for project in names.get(m.group(1), {m.group(1)}):
                gce.setdefault((project, m.group(2), m.group(3)), []).append(n["id"])
    return ec2, vms, subs, gce, names


def stitch_nodes(g: SecurityGraph) -> List[dict]:
    """Join each Kubernetes node to the cloud instance it is, and return one row per node.

    The join is an EQUALITY on what the node's own ``spec.providerID`` names, parsed by
    the cloud providers' verified shapes only (``engine/k8s_nodes``, which states the
    facts on each ``KubeNode``): an EC2 instance id, a Compute Engine project, zone and
    instance name, an Azure virtual machine's resource id. The edge
    ``KubeNode -ATTACHED_TO-> instance`` is drawn only when the union holds that
    instance, so the instance's own identity (its instance profile, managed identity or
    service account, drawn by that cloud's scan) is reachable from the pods on the node.

    NOTHING IS INVENTED. A node whose instance no connected scope's graph holds gets no
    edge and a row saying which scope would hold it; so does an Azure scale-set instance,
    which the Azure inventory does not read. An instance id two connected accounts both
    hold joins neither. The field is the cluster's own statement, so when nodes of more
    than one cluster name the same instance every such edge is CONDITIONED: only one of
    them can be it. Only the union is edited."""
    ec2, vms, subs, gce, names = _instance_index(g)
    found: List[Tuple[Mapping, str, str]] = []          # (node, state, instance | reason)
    for n in sorted(g.nodes("KubeNode"), key=lambda x: x["id"]):
        p = _props(n)
        kind = str(p.get("instance_kind") or "")
        if not kind:
            found.append((n, NODE_UNDETERMINED, str(p.get("undetermined") or
                                                    "spec.providerID names no instance")))
        elif kind == "ec2-instance":
            iid = str(p.get("aws_instance_id") or "")
            hits = sorted(set(ec2.get(iid, ())))
            if len(hits) == 1:
                found.append((n, NODE_JOINED, hits[0]))
            elif hits:
                found.append((n, NODE_UNRESOLVED,
                              f"{len(hits)} instances in the connected AWS accounts carry "
                              f"the id {iid}, so which one this node is is not established"))
            else:
                found.append((n, NODE_UNRESOLVED,
                              f"no connected AWS account's graph holds instance {iid}: the "
                              f"account that runs it is not connected in this workspace, "
                              f"or its scan did not draw this instance"))
        elif kind == "gce-instance":
            project = str(p.get("gcp_project") or "")
            key = (project, str(p.get("gcp_zone") or ""), str(p.get("gcp_instance") or ""))
            hits = sorted(set(gce.get(key, ())))
            if len(hits) == 1:
                found.append((n, NODE_JOINED, hits[0]))
            elif hits:
                found.append((n, NODE_UNRESOLVED,
                              f"{len(hits)} instances in the connected projects match "
                              f"{'/'.join(key)}, so which one this node is is not "
                              f"established"))
            elif project in names:
                found.append((n, NODE_UNRESOLVED,
                              f"Google Cloud project {project} is connected, but its graph "
                              f"holds no instance {key[2]} in zone {key[1]}"))
            else:
                found.append((n, NODE_UNRESOLVED,
                              f"Google Cloud project {project} is not connected in this "
                              f"workspace, so the instance and its service account are "
                              f"not established"))
        elif kind == "azure-vm":
            rid = str(p.get("azure_resource_id") or "")
            sub = rid.split("/")[2] if rid.count("/") > 2 else ""
            if rid in vms:
                found.append((n, NODE_JOINED, vms[rid]))
            elif sub in subs:
                found.append((n, NODE_UNRESOLVED,
                              f"Azure subscription {sub} is connected, but its graph holds "
                              f"no virtual machine {rid}"))
            else:
                found.append((n, NODE_UNRESOLVED,
                              f"Azure subscription {sub} is not connected in this "
                              f"workspace, so the virtual machine and its managed identity "
                              f"are not established"))
        elif kind == "azure-vmss-vm":
            found.append((n, NODE_UNRESOLVED,
                          "this node is a scale set instance, and the Azure inventory "
                          "reads virtual machines only, not scale sets or their "
                          "instances, so the scale set's managed identity is not joined"))
        elif kind == "fargate":
            found.append((n, NODE_NO_INSTANCE, "an AWS Fargate node is not an instance"))
        else:
            found.append((n, NODE_UNDETERMINED,
                          f"the instance kind {kind} is not one this join knows"))
    # which clusters' nodes name each instance: the field is a claim, and one instance is
    # one node of one cluster
    claimed: Dict[str, Set[str]] = {}
    for n, state, what in found:
        if state == NODE_JOINED:
            claimed.setdefault(what, set()).add(str(_props(n).get("cluster_uid") or n["id"]))
    on_node: Dict[str, List[Mapping]] = {}
    for e in g.edges("ATTACHED_TO"):
        if (g.node(e["src"]) or {}).get("kind") == "KubePod":
            on_node.setdefault(e["dst"], []).append(e)
    rows = []
    for n, state, what in found:
        p = _props(n)
        pods = on_node.get(n["id"], [])
        row = {"node": n["id"], "name": str(p.get("name") or ""),
               "cluster_uid": str(p.get("cluster_uid") or ""),
               "cluster_scope": str(p.get("scope") or ""),
               "provider_id": p.get("provider_id"), "cloud": str(p.get("cloud") or ""),
               "instance_kind": str(p.get("instance_kind") or ""), "state": state,
               "pods": len(pods),
               "pods_on_node_network": sum(1 for e in pods
                                           if not e["props"].get("conditioned"))}
        if state != NODE_JOINED:
            rows.append({**row, "reason": what})
            continue
        clusters = sorted(claimed[what])
        condition = "" if len(clusters) == 1 else (
            f"nodes of {len(clusters)} connected clusters ({', '.join(clusters)}) name "
            f"this instance in spec.providerID, and it is a node of only one")
        g.add_edge(n["id"], what, "ATTACHED_TO", conditioned=bool(condition),
                   basis=BASIS_NODE, provider_id=p.get("provider_id"),
                   **({"condition": condition} if condition else {}))
        rows.append({**row, "instance": what, "conditioned": bool(condition),
                     **({"condition": condition} if condition else {}),
                     "identities": sorted({e["dst"] for e in g.out_edges(
                         what, _NODE_IDENTITY_EDGES)})})
    return rows


# ── the analysis the hub serves ───────────────────────────────────────────────────────
def _providers_in(g: SecurityGraph) -> Tuple[str, ...]:
    provs = set()
    for n in g.nodes():
        p = cnapp_kinds.kind_info(n.get("kind")).provider
        if p and p != "shared":
            provs.add(p)
    return tuple(sorted(provs)) or ("aws",)


def _spans_providers(g: SecurityGraph, nodes) -> bool:
    provs = {cnapp_kinds.kind_info((g.node(n) or {}).get("kind")).provider for n in nodes}
    return len(provs - {"shared"}) > 1


def _admin_terminals(g: SecurityGraph) -> List[str]:
    return sorted([n["id"] for n in g.nodes("AdminCapability")]
                  + [n["id"] for n in g.nodes("KubeAdminCapability")])


def _uncond(e: Mapping) -> bool:
    return not e["props"].get("conditioned") and not e["props"].get("has_condition")


@dataclass
class CrossCloudAnalysis:
    graph: SecurityGraph
    wi_edges: List                     # cnapp_join.WorkloadIdentityEdge
    edges: List[FederationEdge]
    boundaries: List[OpenBoundary]
    #: one row per FederatedSubject node: what it is and what it reaches
    subjects: List[dict]
    #: one row per identity-provider group another cloud grants access to
    groups: List[dict] = None
    paths: List = None                 # the paths that span more than one provider
    chokes: List = None
    accounts: List[str] = None
    scopes: List[str] = None
    coverage: dict = None
    #: AWS accounts whose scan recorded no federation facts (--federation-facts off). Only
    #: the trusts IAMPE-23 flags are stitched for them; a role that trusts a tenant, a
    #: project or a cluster is NOT ASSESSED there, and that is not a clean result.
    aws_without_facts: List[str] = None
    #: what the union knows about IAM Identity Center (``identity_center_coverage``)
    identity_center: dict = None
    #: connected clusters named as the cloud-managed cluster they are (``cluster_links``)
    clusters: List[dict] = None
    #: EKS nodes joined to the same object in a connected cluster's scan (``merge_aliases``)
    aliases: List[dict] = None
    #: one row per Kubernetes node: the cloud instance it is, or why none is joined
    #: (``stitch_nodes``)
    node_links: List[dict] = None


#: The node kinds an EKS scan builds under its cluster's ARN and names a neutral twin for.
ALIAS_KINDS = frozenset({"KubeAdminCapability", "KubeServiceAccount", "KubePod"})


def merge_aliases(g: SecurityGraph) -> List[dict]:
    """Join each EKS-built Kubernetes node to its twin in a connected cluster's scan.

    Contract v2 (docs/MULTICLOUD_ROADMAP.md, decision #7): an AWS scan names, on each
    Kubernetes node it keys on a cluster ARN, the id the same object has in the cluster's
    own scan (``alias_of``, from the cluster's kube-system namespace UID). When the union
    holds that twin, with the same kind, the two are ONE object: every edge of the EKS
    node is moved onto the twin, so a path through IRSA or an EKS access entry continues
    into the cluster's own graph and the reverse. The EKS node stays, without edges, and
    says where it went (``aliased_to``). A twin the union does not hold (the cluster is
    not connected) leaves the EKS node exactly as it was: nothing is inferred about it."""
    rows = []
    for n in sorted(g.nodes(), key=lambda x: x["id"]):
        if n.get("kind") not in ALIAS_KINDS:
            continue
        twin_id = _props(n).get("alias_of")
        twin = g.node(twin_id) if twin_id else None
        if not twin or twin_id == n["id"] or twin.get("kind") != n.get("kind"):
            continue
        legacy = n["id"]
        moved = 0
        for e in [e for e in g.edges() if legacy in (e["src"], e["dst"])]:
            src = twin_id if e["src"] == legacy else e["src"]
            dst = twin_id if e["dst"] == legacy else e["dst"]
            g.remove_edge(e["src"], e["dst"], e["kind"])
            g.add_edge(src, dst, e["kind"], **e["props"])
            moved += 1
        g.add_node(legacy, n["kind"], aliased_to=twin_id)
        g.add_node(twin_id, twin["kind"], eks_node=legacy)
        rows.append({"eks_node": legacy, "node": twin_id, "kind": n["kind"],
                     "cluster_uid": str(_props(n).get("cluster_uid") or ""),
                     "edges_moved": moved})
    return rows


def _subject_rows(g: SecurityGraph, nodes: Sequence[str], admins: Sequence[str],
                  path_edges) -> List[dict]:
    """What each shared subject reaches: the trusts that accept it and the admin terminals
    behind them, split by whether every hop is proven. A subject that starts no internet
    path is still a party that holds this much of the estate."""
    rows = []
    admin_set = set(admins)
    for nid in nodes:
        p = _props(g.node(nid) or {})
        targets = sorted(e["dst"] for e in g.out_edges(nid, {"CAN_ASSUME"}))
        if not targets:
            continue
        reach_any = set(g.reachable(nid, path_edges, max_hops=64)) & admin_set
        reach_sure = set(g.reachable(nid, path_edges, max_hops=64,
                                     edge_filter=_uncond)) & admin_set
        provs = sorted({cnapp_kinds.kind_info((g.node(t) or {}).get("kind")).provider
                        for t in targets} - {"shared"})
        rows.append({
            "node": nid, "issuer": p.get("issuer"), "subject": p.get("subject"),
            "name": p.get("name"), "public_issuer": bool(p.get("public")),
            "internet_exposed": any(e["dst"] == nid
                                    for e in g.out_edges(INTERNET, {"EXPOSED_TO"})),
            "trusted_by": targets, "providers": provs,
            "reaches_admin": sorted(reach_sure),
            "reaches_admin_conditioned": sorted(reach_any - reach_sure)})
    return rows


def _group_rows(g: SecurityGraph, nodes: Sequence[str], admins: Sequence[str],
                path_edges) -> List[dict]:
    """What each joined identity-provider group reaches, cloud by cloud. A group is how
    PEOPLE get access, and nothing in the graph exposes a person, so a group starts no
    internet path. It is still one object that holds this much of the estate: whoever
    controls its membership, or any one member's sign-in, holds all of it.

    ``providers`` are the clouds where it PROVABLY reaches an admin;
    ``providers_conditioned`` those it reaches only through a conditioned hop; and
    ``undetermined`` the clouds where a role it holds could not be decided, with the
    reason. A cloud named there is not established, never "not reached"."""
    admin_set = set(admins)
    rows = []
    for nid in nodes:
        p = _props(g.node(nid) or {})
        reach_any = set(g.reachable(nid, path_edges, max_hops=64)) & admin_set
        reach_sure = set(g.reachable(nid, path_edges, max_hops=64,
                                     edge_filter=_uncond)) & admin_set
        granted = sorted(e["dst"] for e in g.out_edges(nid, {"CAN_ASSUME"}))
        sure = sorted({_admin_provider(g, a) for a in reach_sure} - {""})
        undetermined = {}
        if p.get("undetermined"):
            undetermined["azure"] = str(p["undetermined"])
        for dst in granted:
            dp = _props(g.node(dst) or {})
            if dp.get("undetermined"):
                prov = cnapp_kinds.kind_info((g.node(dst) or {}).get("kind")).provider
                undetermined[prov] = str(dp["undetermined"])
        rows.append({
            "node": nid, "group_id": p.get("principal_id"), "tenant_id": p.get("tenant_id"),
            "members_read": bool(p.get("members_read")),
            "member_count": p.get("member_count"), "user_count": p.get("user_count"),
            "granted_in": granted,
            "providers": sure,
            "providers_conditioned": sorted(
                {_admin_provider(g, a) for a in reach_any - reach_sure} - {""} - set(sure)),
            "undetermined": undetermined,
            "reaches_admin": sorted(reach_sure),
            "reaches_admin_conditioned": sorted(reach_any - reach_sure)})
    rows.sort(key=lambda r: (-len(r["providers"]), -len(r["reaches_admin"]), r["node"]))
    return rows


def node_rows(g: SecurityGraph, ids) -> Dict[str, dict]:
    """What a screen needs to draw a node it was only given the id of: its kind, the cloud
    it belongs to and a name. The cloud is the KIND's provider; an admin terminal's kind is
    shared, so its own id says (``_admin_provider``). A node the union does not hold is
    left out: the caller shows the bare id, never a guessed cloud."""
    out: Dict[str, dict] = {}
    for nid in sorted({str(i) for i in ids if i}):
        n = g.node(nid)
        if not n:
            continue
        p = _props(n)
        prov = cnapp_kinds.kind_info(n.get("kind")).provider or "shared"
        if prov == "shared":
            prov = _admin_provider(g, nid) or "shared"
        name = p.get("name") or p.get("display_name") or p.get("label")
        out[nid] = {"kind": n.get("kind"), "provider": prov,
                    **({"name": str(name)} if name else {})}
    return out


def _admin_provider(g: SecurityGraph, admin: str) -> str:
    """Which cloud an admin terminal belongs to. The kind is shared across clouds, so the
    terminal's own id says: every provider's graph prefixes its admin nodes."""
    if admin.startswith("ow:azure:"):
        return "azure"
    if admin.startswith("ow:gcp:"):
        return "gcp"
    if admin.startswith("capability:admin:"):
        return "aws"
    if (g.node(admin) or {}).get("kind") == "KubeAdminCapability":
        return "kubernetes"
    return ""


def analyze(aws_graphs: Mapping[str, dict], scope_graphs: Mapping[str, dict]
            ) -> CrossCloudAnalysis:
    """Union one workspace's AWS account graphs and non-AWS scope graphs, stitch every
    cross-cloud trust, and enumerate the paths that cross from one cloud (or one shared
    issuer) into another. The AWS accounts are unioned the way the AWS estate view unions
    them, so a path can also cross accounts on its way. Sources are the internet and every
    pod (a possible foothold); terminals are every account's, subscription's, project's
    and cluster's admin, and every crown-jewel store. Only paths that span more than one
    provider are returned: a single-cloud path is on that scope's own screen. The search
    runs one connected component at a time (``engine/cnapp_estate``)."""
    if aws_graphs:
        g, _hops = aws_crossaccount.build_estate_graph(dict(aws_graphs))
    else:
        g = SecurityGraph()
    g.merge(cnapp_join.union_scope_graphs(scope_graphs))
    aliases = merge_aliases(g)
    node_links = stitch_nodes(g)
    wi_edges = cnapp_join.stitch_workload_identity(g)
    st = stitch(g, aws_accounts=aws_graphs.keys(),
                already={(e.managed_identity, e.fic_name) for e in wi_edges})
    grp = stitch_groups(g, aws_accounts=aws_graphs.keys())
    vocab = C.vocabulary(_providers_in(g))
    admins = _admin_terminals(g)
    crowns = frozenset(C.crown_nodes(g)) - set(admins)
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    sources = {INTERNET} | {n["id"] for n in g.nodes("KubePod")}
    res = cnapp_estate.enumerate_estate(
        g, sources, admins, crowns, _uncond, aws_deepplane.is_exploitable,
        lambda nid: nid in threatened, vocab=vocab,
        keep=lambda nodes: _spans_providers(g, nodes), with_chokes=True)
    return CrossCloudAnalysis(
        graph=g, wi_edges=wi_edges, edges=st.edges + grp.edges,
        boundaries=st.boundaries + grp.boundaries,
        subjects=_subject_rows(g, st.subjects, admins, vocab.path_edges),
        groups=_group_rows(g, grp.subjects, admins, vocab.path_edges),
        paths=res.paths, chokes=res.chokes, accounts=sorted(aws_graphs),
        scopes=sorted(scope_graphs), coverage=res.coverage(),
        aws_without_facts=sorted(a for a, gd in aws_graphs.items()
                                 if not _has_facts(gd)),
        identity_center=identity_center_coverage(g) if aws_graphs else None,
        clusters=cluster_links(g), aliases=aliases, node_links=node_links)


def _has_facts(graph: Mapping) -> bool:
    """Did this AWS account's scan record its roles' federation facts? True when any role
    node carries the prop (an empty list is a fact). An account with no role at all has
    nothing to assess."""
    roles = [n for n in (graph or {}).get("nodes") or ()
             if isinstance(n, Mapping) and n.get("kind") == "IAMRole"]
    return not roles or any("federated_trusts" in n for n in roles)
