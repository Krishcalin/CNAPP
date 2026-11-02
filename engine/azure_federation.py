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

WHAT COUNTS. Only a credential whose audience is a token-exchange audience
(``api://AzureADTokenExchange``, or AKS identity binding) can be used this way; a credential
for some other audience is not a workload-identity trust and is dropped. The 2024-11-30 API
returns an exact ``subject``; the preview "flexible" matching (``claimsMatchingExpression``)
is offered only for GitHub, GitLab and Terraform Cloud issuers, never Kubernetes, so a
cluster subject is always matched exactly.

Pure: stdlib only, no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

#: Audiences a projected Kubernetes token can be exchanged under. Anything else is a
#: federation for some other purpose (a CI pipeline, another cloud) and not this edge.
TOKEN_EXCHANGE_AUDIENCES = frozenset({"api://AzureADTokenExchange", "api://AKSIdentityBinding"})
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
            auds = {str(a) for a in (fic.get("audiences") or [])}
            subject = str(fic.get("subject") or "")
            issuer = str(fic.get("issuer") or "")
            if not (auds & TOKEN_EXCHANGE_AUDIENCES) or not subject or not issuer:
                continue
            out.append(Trust(
                principal_id=pid, client_id=str(rec.get("client_id") or ""),
                identity_id=str(rec.get("identity_id") or ""),
                identity_name=str(rec.get("name") or ""),
                issuer=issuer, subject=subject, fic_name=str(fic.get("name") or ""),
                audiences=tuple(sorted(auds & TOKEN_EXCHANGE_AUDIENCES))))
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


def unreviewed(fic: Mapping) -> Optional[str]:
    """Why a federated credential admits a token minted for code nobody has reviewed yet,
    or None (§6.1 path #6). Two shapes: GitHub Actions' ``pull_request`` subject, which a
    workflow run for a pull request carries before its changes are reviewed; and a
    flexible credential (``claimsMatchingExpression``), whose one pattern can admit many
    repositories, branches or workflows. Only a token-exchange audience counts."""
    if not {str(a) for a in (fic.get("audiences") or [])} & TOKEN_EXCHANGE_AUDIENCES:
        return None
    expr = fic.get("claimsMatchingExpression")
    if isinstance(expr, Mapping) and str(expr.get("value") or "").strip():
        return "a claims-matching expression instead of one exact subject"
    issuer = _low(fic.get("issuer")).rstrip("/")
    github = issuer == GITHUB_ISSUER or issuer.startswith(GITHUB_ISSUER + "/")
    if github and str(fic.get("subject") or "").endswith(":pull_request"):
        return "GitHub Actions' pull_request subject"
    return None
