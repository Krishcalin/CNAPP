#!/usr/bin/env python3
"""aws_expiry.py — a domain registration or a certificate that has lapsed, or is about to
(attack surface feature 10).

Two checks, declared once through ``aws_checkdef``:

* ``R53-07`` — a domain registered through Route 53 Domains has expired, or expires
  within ``SOON_DAYS`` with automatic renewal off. A lapsed domain can be registered by
  anyone, who then receives its mail and serves its names.
* ``IAM-16`` — a TLS certificate stored in IAM has expired, or expires within
  ``SOON_DAYS``. IAM never renews a certificate.

Both read a RECORD: the registration's stated expiry and the certificate's stated
``Expiration``. Neither connects to an endpoint, so neither says what is served on the
wire, and the finding text says so.

Pure. No boto3, no network, no clock: the caller passes the days left.
"""
from __future__ import annotations

from typing import Optional, Tuple

from engine import aws_checkdef as _cd

#: A registration or certificate this close to its expiry is reported.
SOON_DAYS = 30

#: Same controls as R53-03 (the registration's transfer lock): the domain's integrity.
_DOMAIN = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-20"}
#: Same controls as ACM-01 (certificate expiry), without its CIS number: the mapping
#: holds no CIS recommendation for these two.
_CERT = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-12"}


def domain_verdict(days: Optional[int], auto_renew: bool) -> Tuple[str, str]:
    """(status, message) for a registered domain with ``days`` left (None: the record
    states no expiry date, which is WARN, never PASS)."""
    if days is None:
        return "WARN", "The registration record states no expiry date"
    if days < 0:
        return "FAIL", f"Domain registration EXPIRED {abs(days)}d ago"
    if days <= SOON_DAYS and not auto_renew:
        return "FAIL", f"Domain registration expires in {days}d and auto-renew is OFF"
    if days <= SOON_DAYS:
        return "PASS", f"Domain registration expires in {days}d; auto-renew is ON"
    return "PASS", f"Domain registration valid for {days}d"


def certificate_verdict(days: Optional[int]) -> Tuple[str, str]:
    """(status, message) for an IAM server certificate with ``days`` left."""
    if days is None:
        return "WARN", "The certificate record states no expiry date"
    if days < 0:
        return "FAIL", f"IAM server certificate EXPIRED {abs(days)}d ago"
    if days <= SOON_DAYS:
        return "WARN", f"IAM server certificate expires in {days}d"
    return "PASS", f"IAM server certificate valid for {days}d"


CHECKS = _cd.register(
    _cd.CheckDef(
        id="R53-07", section="ROUTE53", severity="HIGH", compliance=_DOMAIN,
        remediation=("Renew the domain and turn on automatic renewal: aws route53domains "
                     "renew-domain --domain-name <DOMAIN> --duration-in-years 1 "
                     "--current-expiry-year <YEAR> then aws route53domains "
                     "enable-domain-auto-renew --domain-name <DOMAIN>"),
        risk=("A domain registered through Route 53 Domains has passed its expiry date, or "
              "is within 30 days of it with automatic renewal turned off. When a "
              "registration ends, the registry first stops resolving the domain. Then it "
              "releases the domain, and anyone can register it. The new holder controls "
              "every name under it. They receive mail sent to its addresses, including "
              "password-reset mail for accounts registered with those addresses. They can "
              "obtain TLS certificates for it. They can serve content on hostnames that "
              "applications, partners and old links still trust. This finding reads the "
              "registration record. It does not resolve the domain."),
        impact=("The domain is lost. Everything served under it stops working. If someone "
                "else registers it, they can read its mail and pretend to be its sites."),
        steps=("Read the registration: aws route53domains get-domain-detail --domain-name "
               "<DOMAIN> --query '[ExpirationDate,AutoRenew,StatusList]'",
               "If the domain is still needed, renew it now: aws route53domains renew-domain "
               "--domain-name <DOMAIN> --duration-in-years 1 --current-expiry-year <YEAR>",
               "Turn on automatic renewal so it cannot expire again: aws route53domains "
               "enable-domain-auto-renew --domain-name <DOMAIN>",
               "Confirm the account's billing contact and payment method are current. A "
               "failed renewal charge ends the registration in the same way as auto-renew "
               "being off.",
               "If the domain is being retired on purpose, first remove every DNS record, "
               "mail route and login that depends on it. Record the decision.",
               "Re-scan and confirm R53-07 passes for the domain."),
        permissions=(_cd.Perm("route53domains:ListDomains",
                              "lists the domains registered in the account; without it no "
                              "registration is read and R53-07 is not evaluated"),
                     _cd.Perm("route53domains:GetDomainDetail",
                              "reads each registration's expiry date and auto-renew flag; "
                              "without it a lapsing domain cannot be told from a current one"))),
    _cd.CheckDef(
        id="IAM-16", section="IAM", severity="HIGH", compliance=_CERT,
        remediation=("Replace the certificate where it is still used, then delete it: aws iam "
                     "list-server-certificates to find it, move each listener or distribution "
                     "to a current certificate (ACM renews its own), then aws iam "
                     "delete-server-certificate --server-certificate-name <NAME>"),
        risk=("A TLS certificate stored in IAM has passed its expiry date or is within 30 "
              "days of it. IAM only stores a certificate. It never renews one and raises no "
              "alarm when one expires. If a load balancer listener or a CloudFront "
              "distribution still serves it, every client is shown a certificate error on "
              "the day it expires. Users who have learned to click through such errors are "
              "then easier to intercept. An expired certificate that nothing uses makes "
              "the certificates that matter harder to find. This finding reads the "
              "certificate's record, not what an endpoint serves."),
        impact=("TLS fails for every client of an endpoint that still serves the "
                "certificate. Where users bypass the error, protection against "
                "interception is weaker."),
        steps=("List the certificates and their expiry: aws iam list-server-certificates "
               "--query 'ServerCertificateMetadataList[].[ServerCertificateName,Expiration,Arn]'",
               "Find what still serves it: aws elbv2 describe-listeners --load-balancer-arn "
               "<LB_ARN> --query 'Listeners[].Certificates[].CertificateArn' for each load "
               "balancer, and the ViewerCertificate of each CloudFront distribution.",
               "Request a replacement in ACM, which renews its own certificates: aws acm "
               "request-certificate --domain-name <DOMAIN> --validation-method DNS",
               "Move each listener to it: aws elbv2 modify-listener --listener-arn "
               "<LISTENER_ARN> --certificates CertificateArn=<ACM_ARN>",
               "Delete the old certificate once nothing serves it: aws iam "
               "delete-server-certificate --server-certificate-name <NAME>",
               "Re-scan and confirm IAM-16 passes."),
        permissions=(_cd.Perm("iam:ListServerCertificates",
                              "lists the certificates stored in IAM with their expiry dates; "
                              "without it IAM-16 is not evaluated and a front serving one "
                              "shows its certificate expiry as not read"),)),
)
