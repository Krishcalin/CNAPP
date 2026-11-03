#!/usr/bin/env python3
"""azure_federation.py — federated identity credentials as workload-identity trust (Phase
1, Kubernetes slice 3, of docs/MULTICLOUD_ROADMAP.md; §6.5 "Workload identity", the Azure
WI row).

A Kubernetes pod reaches an Azure identity through a FEDERATED IDENTITY CREDENTIAL on a
user-assigned managed identity: the identity trusts a token whose issuer is the cluster's
OpenID issuer and whose subject is ``system:serviceaccount:<namespace>:<name>``. The pod's
projected token is exchanged for the identity's, so the pod gains whatever that identity
may do. The edge is authoritative FROM THE CLOUD SIDE (decision #6): it exists only when a
credential on the identity names the issuer and subject, never from the pod's annotation.

Federated identity credentials are not in Azure Resource Graph, so each identity's are read
one by one through Azure Resource Manager (``providers/azure_client.FederatedCredentialSource``).
This module is the pure part: it turns those reads into trust records, keeping only the ones
that could actually mint a workload-identity token.

WHAT COUNTS. Every credential with an issuer, a subject and an audience is a trust. Entra
checks that the presented token's ``aud`` is one the credential lists, and the token's
audience is chosen by whoever mints it: a pod spec sets its projected token's audience, a
GitHub workflow asks for any audience it likes. So an audience other than the documented
token-exchange ones (``api://AzureADTokenExchange`` and its US Government and China
equivalents, or AKS identity binding) is a credential a workload has to ask for
differently, never a credential nobody can use; the join marks such a pod's path
conditioned rather than dropping it. The 2024-11-30 API returns an exact ``subject``; the
preview "flexible" matching (``claimsMatchingExpression``) is offered for GitHub, GitLab and
Terraform Cloud issuers, never Kubernetes, so a cluster subject is always matched exactly.
A credential with neither a subject nor an expression in what was read is reported as
unreadable (``unreadable``), never ignored: a flexible credential's expression is not
returned at every API version.

Pure: stdlib only, no SDK, no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

#: The documented token-exchange audiences, one per cloud, plus AKS identity binding: the
#: audience the workload-identity webhook and Azure/login present by default. A credential
#: listing another audience is still a trust; a workload has to ask for that audience.
TOKEN_EXCHANGE_AUDIENCES = frozenset({
    "api://AzureADTokenExchange", "api://AzureADTokenExchangeUSGov",
    "api://AzureADTokenExchangeChina", "api://AKSIdentityBinding"})
#: A Kubernetes service-account subject: ``system:serviceaccount:<namespace>:<name>``.
_K8S_SUBJECT_PREFIX = "system:serviceaccount:"


@dataclass(frozen=True)
class Trust:
    """One usable workload-identity trust: this managed identity trusts this issuer+subject."""
    principal_id: str          # the managed identity's object id (the graph node key)
    client_id: str
    identity_id: str           # the ARM resource id of the user-assigned identity
    identity_name: str
    issuer: str
    subject: str
    fic_name: str
    #: the token-exchange audiences the credential accepts; a pod must present one of them
    audiences: Tuple[str, ...] = ()

    @property
    def is_kubernetes(self) -> bool:
        return self.subject.startswith(_K8S_SUBJECT_PREFIX)

    def to_dict(self) -> dict:
        return {"issuer": self.issuer, "subject": self.subject, "fic_name": self.fic_name,
                "client_id": self.client_id, "identity_name": self.identity_name,
                "audiences": list(self.audiences)}


def _low(x) -> str:
    return str(x or "").strip().lower()


def trusts(federated_credentials: List[Mapping]) -> List[Trust]:
    """Every usable workload-identity trust across the identities' federated credentials.
    A record whose FICs could not be read (``gap``) contributes none — the caller records
    that as NOT EVALUATED, never as "no trust"."""
    out: List[Trust] = []
    for rec in federated_credentials or []:
        if rec.get("gap"):
            continue
        pid = _low(rec.get("principal_id"))
        if not pid:
            continue
        for fic in rec.get("fics") or []:
            auds = {str(a) for a in (fic.get("audiences") or []) if str(a)}
            subject = str(fic.get("subject") or "")
            issuer = str(fic.get("issuer") or "")
            if not auds or not subject or not issuer:
                continue
            out.append(Trust(
                principal_id=pid, client_id=str(rec.get("client_id") or ""),
                identity_id=str(rec.get("identity_id") or ""),
                identity_name=str(rec.get("name") or ""),
                issuer=issuer, subject=subject, fic_name=str(fic.get("name") or ""),
                audiences=tuple(sorted(auds))))
    return out


def by_principal(federated_credentials: List[Mapping]) -> Dict[str, List[Trust]]:
    """Usable trusts grouped by the managed identity's object id (the graph node key)."""
    out: Dict[str, List[Trust]] = {}
    for t in trusts(federated_credentials):
        out.setdefault(t.principal_id, []).append(t)
    return out


def match(trust: Trust, cluster_issuer: Optional[str], sa_subject: Optional[str]) -> bool:
    """Does ``trust`` admit the service account identified by ``cluster_issuer`` and
    ``sa_subject`` (``system:serviceaccount:<ns>:<name>``)? Both must be known and equal —
    an issuer we could not read never matches, so a missing issuer yields no edge."""
    if not cluster_issuer or not sa_subject:
        return False
    return _low(trust.issuer) == _low(cluster_issuer) and trust.subject == sa_subject


#: GitHub Actions' OpenID issuer; an enterprise with its own issuer appends its slug.
GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
#: One DNS label, for the subdomain of a GitHub Enterprise Cloud issuer.
_LABEL = re.compile(r"^[a-z0-9-]{1,63}$")


def is_github(issuer) -> bool:
    """GitHub Actions' issuer, an enterprise slug under it, GitHub Enterprise Cloud with
    data residency (host ``token.actions.<subdomain>.ghe.com``), or GitHub Enterprise Server
    (path ``/_services/token`` on the server's own host). GitHub documents the same
    ``repo:<org>/<repo>:...`` subjects for all of them. Matched by structure, not by a URL
    pattern: the issuer is an identifier this module compares, never a host it calls."""
    i = _low(issuer).rstrip("/")
    if i == GITHUB_ISSUER or i.startswith(GITHUB_ISSUER + "/"):
        return True
    u = urlparse(i)
    if u.scheme != "https" or not u.hostname:
        return False
    labels = u.hostname.split(".")
    ghe_cloud = (len(labels) == 5 and labels[:2] == ["token", "actions"]
                 and labels[3:] == ["ghe", "com"] and bool(_LABEL.match(labels[2])))
    return ghe_cloud or u.path == "/_services/token"


def _has_expression(fic: Mapping) -> bool:
    expr = fic.get("claimsMatchingExpression")
    return isinstance(expr, Mapping) and bool(str(expr.get("value") or "").strip())


def unreviewed(fic: Mapping) -> Optional[str]:
    """Why a federated credential admits a token minted for code nobody has reviewed yet,
    or None (§6.1 path #6). Two shapes: GitHub Actions' ``pull_request`` subject, which a
    workflow run for a pull request carries before its changes are reviewed; and a
    flexible credential (``claimsMatchingExpression``), whose one pattern can admit many
    repositories, branches or workflows. The audience does not matter: a workflow asks
    for whatever audience the credential names."""
    if not [a for a in (fic.get("audiences") or []) if str(a)]:
        return None
    if _has_expression(fic):
        return "a claims-matching expression instead of one exact subject"
    if is_github(fic.get("issuer")) and str(fic.get("subject") or "").endswith(":pull_request"):
        return "GitHub Actions' pull_request subject"
    return None


def unreadable(fic: Mapping) -> Optional[str]:
    """Why a federated credential's matching rule is not in what was read, or None: it has
    an issuer but neither a subject nor an expression. A flexible credential's expression is
    not returned at every API version, and dropping such a credential reads as "nothing
    trusts this identity"."""
    if fic.get("issuer") and not fic.get("subject") and not _has_expression(fic):
        return ("its matching rule was not reported (neither a subject nor a claims-matching "
                "expression; a flexible credential's expression is not returned at every API "
                "version)")
    return None
