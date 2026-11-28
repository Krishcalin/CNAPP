#!/usr/bin/env python3
"""cnapp_provider.py — the provider plugin contract and registry (F5 of
docs/MULTICLOUD_ROADMAP.md, §4.2).

The hub scans a SCOPE (an AWS account today; an Azure subscription, a GCP project, an
OCI tenancy... later). Which code scans it is decided here, from the scope uid alone
(``cnapp_ref.provider_of_scope``), not by an ``if provider == ...`` chain in the hub.

THE CONTRACT IS DELIBERATELY ONE OPERATION FOR NOW. Every provider has ``scan``: take a
session and a request, return a run scanner that the hub projects with
``serialize_scanner``. The AWS plugin implements it by running ``AWSLiveScanner``
unchanged — AWS is "provider zero" and is not decomposed. The staged pipeline the
roadmap describes (discover / preflight / collect / normalize / checks / project /
access / exposure / sidescan / signals / manifest) arrives with the first non-AWS
provider, so its shape is set by a real implementation rather than guessed in advance.

Pure: no I/O, no provider imports. The hub builds the registry (it may import
``providers/``); the engine never does.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Protocol, Sequence, Tuple

from engine import cnapp_ref


@dataclass(frozen=True)
class ScanRequest:
    """What to scan. ``sections``/``all_regions`` are AWS-shaped today and stay so until
    a second provider needs something else — then this grows, it is not guessed."""
    scope_uid: str
    region: str = "us-east-1"
    sections: Optional[Sequence[str]] = None
    all_regions: bool = True
    #: The hub's vulnerability bundle (OSV records, EPSS, KEV, exploit sets), for a
    #: provider that matches an OS inventory itself (GCP, engine/gcp_osvuln). None means
    #: no own matching; Google's own vulnerability reports are still read. The AWS plugin
    #: ignores it: the AWS engine takes its bundle through its own arguments.
    vuln_bundle: Optional[Any] = None
    #: A Kubernetes cluster's audit activity as the hub assembled it from a forwarder's
    #: pushed batches (an ``engine.k8s_unused.AuditActivity``). None: no feed, and the
    #: unused-identity checks prove use from pods only. Every other plugin ignores it.
    k8s_activity: Optional[Any] = None
    #: What a cluster's in-cluster runner pushed, as the hub assembled it (an
    #: ``engine.k8s_runner.RunnerFacts``, P2.4). None: the hub holds none, the runner's
    #: checks do not run and the scan says so in a caveat. Every other plugin ignores it.
    k8s_runner: Optional[Any] = None
    #: Kubernetes only: the hub's registry scans of the images a cluster may run, by digest
    #: (``{digest: {"sources": [...], "vulns": [...]}}``, engine/k8s_image_vulns), so a
    #: pod's image CVEs reach its attack paths. None: only the runner's own reads are used.
    image_vulns: Optional[Any] = None
    #: AWS only: record what each role's trust policy says about OIDC federation on the
    #: role's graph node, for the cross-cloud stitcher (engine/cnapp_stitch). On since
    #: contract v2 (decision #7). Other plugins state their trusts unasked and ignore it.
    federation_facts: bool = True
    #: AWS only: read IAM Identity Center's groups and account assignments onto the graph
    #: (extra read calls; on since contract v2). Other plugins ignore it.
    identity_center: bool = True


class Provider(Protocol):
    #: one of ``cnapp_ref.PROVIDERS``
    name: str

    def scan(self, session: Any, request: ScanRequest) -> Any:
        """Run a read-only scan of ``request.scope_uid`` with ``session`` and return the
        run scanner (the object ``serialize_scanner`` projects)."""
        ...


class ConnectionProvider(Provider, Protocol):
    """A provider whose scans start from a stored connection (every cloud but AWS, whose
    accounts keep their own onboarding). The hub's worker uses these two hooks.

    ``open_session(connection, secret_reader)`` builds the session ``scan`` needs and
    MUST assert identity: a token for any tenant but the connection's raises
    ``IdentityMismatch``. ``classify_error(exc)`` returns one of ``ERROR_CLASSES``."""

    def open_session(self, connection: Any, secret_reader: Any) -> Any: ...

    def classify_error(self, exc: BaseException) -> str: ...


class IdentityMismatch(Exception):
    """The credential reached a tenant or account that is not the connection's: the
    confused-deputy hard stop (docs/MULTICLOUD_ROADMAP.md §6.1). A multi-tenant app can
    obtain tokens for every tenant that consented to it, so a scan proceeds only when the
    token's tenant IS the connection's. Nothing is scanned, and the connection is marked
    denied: the trust itself is wrong, not merely unavailable."""


#: A connection-based provider's ``classify_error(exc)`` answers one of these, the
#: connection's health after an error that stopped a scan. Only "unauthorized" says the
#: credential was refused; everything else, a throttle included, is "transient" and never
#: marks the connection denied.
ERROR_CLASSES = ("unauthorized", "transient")


class UnknownProvider(LookupError):
    """No plugin is registered for the provider a scope belongs to. Raised rather than
    falling back to AWS: scanning an Azure subscription with the AWS engine would not
    fail loudly — it would report an empty, clean AWS account."""


class ProviderRegistry:
    """The provider plugins this hub can scan with, keyed by ``Provider.name``."""

    def __init__(self, providers: Iterable[Provider] = ()):
        self._by_name: Dict[str, Provider] = {}
        for p in providers:
            self.register(p)

    def register(self, provider: Provider) -> None:
        name = getattr(provider, "name", None)
        if name not in cnapp_ref.PROVIDERS:
            raise ValueError(f"provider name {name!r} is not one of {cnapp_ref.PROVIDERS}")
        if name in self._by_name:
            raise ValueError(f"a {name} provider is already registered")
        if not callable(getattr(provider, "scan", None)):
            raise ValueError(f"the {name} provider has no scan()")
        self._by_name[name] = provider

    def names(self) -> Tuple[str, ...]:
        return tuple(sorted(self._by_name))

    def get(self, name: str) -> Provider:
        try:
            return self._by_name[name]
        except KeyError:
            raise UnknownProvider(
                f"no {name} provider plugin is registered (have: {self.names()})") from None

    def for_scope(self, scope_uid: str) -> Provider:
        """The plugin that scans ``scope_uid``. ValueError for a malformed uid;
        UnknownProvider for a well-formed one whose provider has no plugin yet."""
        return self.get(cnapp_ref.provider_of_scope(scope_uid))
