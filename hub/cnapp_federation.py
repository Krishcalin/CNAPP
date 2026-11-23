#!/usr/bin/env python3
"""cnapp_federation.py — the hub's keyless credential to Entra ID: a JWT from AWS IAM
outbound identity federation (Phase 1, Azure slice 3, of docs/MULTICLOUD_ROADMAP.md;
§4.10 "Credentials by hub location", hub in AWS -> Azure).

A hub running in AWS needs no secret to reach Azure. AWS STS signs a JWT for the hub's own
IAM role (``GetWebIdentityToken``), and the MonitorCloud app registration carries a federated
identity credential that trusts that issuer and subject; the azure-identity
``ClientAssertionCredential`` presents the JWT and Entra returns a token. Nothing is
stored, nothing rotates, and a leaked JWT expires in minutes.

What is pinned here, from botocore's own model of the call: ``Audience`` (a list) and
``SigningAlgorithm`` are required, and ``DurationSeconds`` is 60 to 3600. The audience is
Entra's token-exchange audience. What is NOT verified here, because it needs a real tenant:
that Entra accepts the token, and the exact issuer and subject the federated credential
must name (roadmap §13, the "Azure FIC trusting AWS outbound federation" spike).
"""
from __future__ import annotations

import re
import time
from typing import Callable, Optional

#: The audience Entra's federated identity credentials require.
ENTRA_AUDIENCE = "api://AzureADTokenExchange"
SIGNING_ALGORITHM = "RS256"
DURATION_SECONDS = 900
#: Refresh this long before the token expires, so a scan never presents a dying one.
REFRESH_MARGIN = 60


class AwsWebIdentityAssertion:
    """A callable for ``ClientAssertionCredential``: each call returns a JWT that AWS STS
    signed for the hub's identity, cached until ``REFRESH_MARGIN`` seconds before expiry."""

    def __init__(self, sts_client_factory: Callable[[], object], *,
                 audience: str = ENTRA_AUDIENCE, algorithm: str = SIGNING_ALGORITHM,
                 duration: int = DURATION_SECONDS, clock: Callable[[], float] = time.time):
        if not 60 <= int(duration) <= 3600:
            raise ValueError("DurationSeconds must be between 60 and 3600")
        self._factory, self._clock = sts_client_factory, clock
        self.audience, self.algorithm, self.duration = audience, algorithm, int(duration)
        self._token: Optional[str] = None
        self._expires = 0.0

    def __call__(self) -> str:
        if self._token and self._clock() < self._expires - REFRESH_MARGIN:
            return self._token
        resp = self._factory().get_web_identity_token(
            Audience=[self.audience], SigningAlgorithm=self.algorithm,
            DurationSeconds=self.duration)
        token = resp.get("WebIdentityToken")
        if not token:
            raise RuntimeError("AWS STS returned no web identity token")
        expiration = resp.get("Expiration")
        self._expires = (expiration.timestamp() if hasattr(expiration, "timestamp")
                         else self._clock() + self.duration)
        self._token = token
        return token


def default_sts_factory(region: Optional[str] = None) -> Callable[[], object]:
    """boto3's STS client for the hub's own AWS identity (the sanctioned AWS transport)."""
    def factory():
        import boto3
        return boto3.client("sts", **({"region_name": region} if region else {}))
    return factory


# ── Google Cloud: the same AWS-signed JWT, presented to a workload identity pool ──────
#: What the hub's assertion IS, for Google's token exchange. From google-auth's own
#: documentation of an external-account credential (``google.auth.external_account``).
GCP_SUBJECT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"

#: The audience a connection stores: the pool provider's full resource name, in the form
#: google-auth documents for the token exchange
#: (//iam.<universe>/projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/ID).
_GCP_AUDIENCE = re.compile(
    r"^//iam\.[a-z0-9.-]+/projects/\d+/locations/global/workloadIdentityPools/"
    r"[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$")


def gcp_audience_problem(audience: str) -> str:
    """Why this is not a pool provider's resource name, or '' when it is."""
    if not _GCP_AUDIENCE.match(audience or ""):
        return ("the provider audience must be the pool provider's full resource name: "
                "//iam.googleapis.com/projects/<project number>/locations/global/"
                "workloadIdentityPools/<pool>/providers/<provider>")
    return ""


def gcp_token_audience(audience: str) -> str:
    """The ``aud`` the hub asks AWS to put in the JWT for this provider: the provider's
    resource name as an https URL. The customer's provider lists exactly this value in
    its allowed audiences (deploy/gcp), so nothing here relies on a provider's default."""
    problem = gcp_audience_problem(audience)
    if problem:
        raise ValueError(problem)
    return "https:" + audience


class GcpAssertions:
    """``audience -> assertion``: one AWS-signed JWT supplier per pool provider, because
    a JWT is minted for one audience. Each caches its own token (AwsWebIdentityAssertion).
    Sovereignty is per connection (D16): nothing here is shared between two providers."""

    def __init__(self, sts_client_factory: Callable[[], object], *,
                 clock: Callable[[], float] = time.time):
        self._factory, self._clock = sts_client_factory, clock
        self._by_audience: dict = {}

    def __call__(self, audience: str) -> AwsWebIdentityAssertion:
        aud = gcp_token_audience(audience)
        if aud not in self._by_audience:
            self._by_audience[aud] = AwsWebIdentityAssertion(
                self._factory, audience=aud, clock=self._clock)
        return self._by_audience[aud]
