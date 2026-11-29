#!/usr/bin/env python3
"""cnapp_ref.py — provider-neutral identifiers (F3 of docs/MULTICLOUD_ROADMAP.md, §4.3).

Two kinds of identifier, and which cloud each belongs to:

  * a **graph node id** is the provider's own globally-unique id, verbatim — an ARN, an
    ARM id, a GCP full resource name, an OCID, an Alibaba ``acs:`` ARN. The provider is
    DERIVED from the id (``provider_of``), never stored beside it, which is what keeps
    the AWS output byte-identical: an AWS node gains no field.
  * a **scope uid** names the unit MonitorCloud scans and bills — an AWS account, an Azure
    subscription, a GCP project, an OCI tenancy, an Alibaba account, a Kubernetes
    cluster. AWS keeps the bare 12-digit account id (every ``account TEXT`` column and
    ``/accounts/{id}`` route keeps working); the others are dotted and URL-safe:
    ``azure.sub.<guid>``, ``gcp.project.<number>``, ``oracle.tenancy.<ocid>``,
    ``ali.account.<uid>``, ``k8s.cluster.<uid>``.

THE AWS DEFAULT, AND WHY IT IS HONEST TODAY. The AWS scanner mints node ids in many ad-hoc
shapes (``eni-1``, ``sg/sg-1``, ``service:ec2.amazonaws.com``, ``capability:admin:<acct>``,
``acct:<acct>:principal:*``...), most built from variables, so they cannot all be listed.
Every OTHER provider's format is distinctive and is matched explicitly; what remains is
attributed to AWS, because AWS is the only thing that builds graphs today. A new
provider must mint ids this module recognises — native ids, or ``ow:<provider>:...`` for
pseudo-nodes — and the provider plugin contract checks that its ids classify back to
itself, so the default cannot quietly absorb a new provider's sloppy id.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict

#: Every provider MonitorCloud has (or will have) a plugin for, by canonical name.
PROVIDERS = ("aws", "azure", "gcp", "oracle", "alibaba", "kubernetes")
#: Nodes no single provider owns: the one public internet, vulnerability ids, and the
#: cross-cloud stitcher's federated subjects (``ow:federation:subject:<issuer>:...``,
#: engine/cnapp_stitch.subject_node), one node for an (issuer, subject) that several
#: clouds' trusts name.
SHARED = "shared"

#: Advisory namespaces that are not specific to one cloud (a CVE is the same CVE on an
#: EC2 instance and an Azure VM). Distro / vendor ids (ALAS, WINEOL, ...) are not here.
_SHARED_VULN = re.compile(r"^(CVE|GHSA|PYSEC|RUSTSEC|GO|OSV|MAL)-")

#: Explicit node-id prefixes, most specific first. Anything unmatched is AWS (see above).
_NODE_PREFIXES = (
    ("capability:k8s-admin:", "kubernetes"),   # an EKS cluster's own admin terminal
    ("k8s:", "kubernetes"),
    ("acs:", "alibaba"),
    ("/subscriptions/", "azure"),
    ("entra:", "azure"),
    ("ocid1.", "oracle"),
)
_GCP_NAME = re.compile(r"^//[a-z0-9\-]+\.googleapis\.com/")
_OW_PSEUDO = re.compile(r"^ow:([a-z][a-z0-9]*):")
#: Short names a pseudo-id may use for a provider: the scope-uid prefix (``k8s`` mints
#: ``ow:k8s:cluster-admin:<uid>``, engine/k8s_source.py). Without this the digit in
#: ``k8s`` kept the id off the pseudo-id rule and the AWS default took it.
_OW_ALIAS = {"k8s": "kubernetes"}
#: Pseudo-id namespaces no provider owns.
_OW_SHARED = frozenset({"federation"})


def provider_of(node_id: str) -> str:
    """The provider a graph node id belongs to: one of ``PROVIDERS``, or ``SHARED``."""
    if not isinstance(node_id, str) or not node_id:
        raise ValueError(f"not a node id: {node_id!r}")
    if node_id == "internet" or _SHARED_VULN.match(node_id):
        return SHARED
    m = _OW_PSEUDO.match(node_id)
    if m:
        name = _OW_ALIAS.get(m.group(1), m.group(1))
        if name in _OW_SHARED:
            return SHARED
        if name not in PROVIDERS:
            raise ValueError(f"ow: pseudo-id names an unknown provider: {node_id!r}")
        return name
    lowered = node_id.lower()
    for prefix, provider in _NODE_PREFIXES:
        if lowered.startswith(prefix):
            return provider
    if _GCP_NAME.match(node_id):
        return "gcp"
    return "aws"


# ── scope uids ────────────────────────────────────────────────────────────────
#: Dotted scope-uid prefix -> (provider, the scope kinds that prefix may carry).
_SCOPE_PREFIX: Dict[str, tuple] = {
    "azure": ("azure", ("tenant", "mg", "sub")),
    "gcp": ("gcp", ("org", "folder", "project")),
    "oracle": ("oracle", ("tenancy", "compartment")),
    "ali": ("alibaba", ("rd", "folder", "account")),
    "k8s": ("kubernetes", ("cluster",)),
}
_PREFIX_OF = {provider: prefix for prefix, (provider, _) in _SCOPE_PREFIX.items()}
_AWS_ACCOUNT = re.compile(r"^\d{12}$")
#: URL-safe native ids: GUIDs, project numbers, OCIDs (which contain dots), UIDs.
_NATIVE = re.compile(r"^[A-Za-z0-9._:\-]+$")


@dataclass(frozen=True)
class ScopeRef:
    provider: str
    kind: str
    native_id: str


def scope_uid(provider: str, kind: str, native_id: str) -> str:
    """Build a scope uid. AWS accounts stay the bare 12-digit id."""
    if provider == "aws":
        if kind != "account" or not _AWS_ACCOUNT.match(native_id or ""):
            raise ValueError(f"an AWS scope is a 12-digit account: {kind!r} {native_id!r}")
        return native_id
    prefix = _PREFIX_OF.get(provider)
    if prefix is None:
        raise ValueError(f"unknown provider {provider!r}")
    if kind not in _SCOPE_PREFIX[prefix][1]:
        raise ValueError(f"{provider} has no scope kind {kind!r}; "
                         f"expected one of {_SCOPE_PREFIX[prefix][1]}")
    if not native_id or not _NATIVE.match(native_id):
        raise ValueError(f"not a URL-safe native id: {native_id!r}")
    return f"{prefix}.{kind}.{native_id}"


def parse_scope_uid(uid: str) -> ScopeRef:
    """Inverse of ``scope_uid``. Raises ValueError for anything that is not one."""
    if not isinstance(uid, str) or not uid:
        raise ValueError(f"not a scope uid: {uid!r}")
    if _AWS_ACCOUNT.match(uid):
        return ScopeRef("aws", "account", uid)
    prefix, sep, rest = uid.partition(".")
    kind, sep2, native = rest.partition(".")
    if not (sep and sep2) or prefix not in _SCOPE_PREFIX:
        raise ValueError(f"not a scope uid: {uid!r}")
    provider, kinds = _SCOPE_PREFIX[prefix]
    if kind not in kinds or not native or not _NATIVE.match(native):
        raise ValueError(f"not a valid {provider} scope uid: {uid!r}")
    return ScopeRef(provider, kind, native)


def provider_of_scope(uid: str) -> str:
    """Which provider scans this scope — the dispatch key for the plugin registry."""
    return parse_scope_uid(uid).provider


def is_scope_uid(uid: str) -> bool:
    try:
        parse_scope_uid(uid)
        return True
    except ValueError:
        return False
