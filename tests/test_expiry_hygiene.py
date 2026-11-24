"""Domain registration and certificate expiry (attack surface feature 10).

Held here:

* ``R53-07``: a registered domain that has lapsed, or lapses within 30 days with
  auto-renew off, fails; a record with no expiry date is WARN, never PASS; a registrar
  read that failed is NOT EVALUATED;
* ``IAM-16``: an IAM server certificate that has expired fails, one about to expire
  warns; no certificates is INFO and a denied listing is NOT EVALUATED;
* an internet-facing load balancer or CloudFront distribution carries the earliest
  expiry among the certificates it serves, and a certificate the scan did not read
  marks it "not read" instead of "not expiring";
* the surface draws the ``certificate_expiring`` factor from that, only against a clock
  it is given, and says it read the record.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_easm, aws_expiry, aws_live_scanner as A           # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402

NOW = datetime.now(timezone.utc)


def _in(days):
    return NOW + timedelta(days=days, hours=1)


# ── the verdicts ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("days,auto,status", [
    (-3, True, "FAIL"), (-3, False, "FAIL"), (10, False, "FAIL"), (10, True, "PASS"),
    (30, False, "FAIL"), (31, False, "PASS"), (400, True, "PASS"), (None, True, "WARN"),
])
def test_a_domain_fails_when_lapsed_or_lapsing_without_auto_renew(days, auto, status):
    assert aws_expiry.domain_verdict(days, auto)[0] == status


@pytest.mark.parametrize("days,status", [
    (-1, "FAIL"), (0, "WARN"), (30, "WARN"), (31, "PASS"), (None, "WARN")])
def test_an_iam_certificate_fails_when_expired_and_warns_when_close(days, status):
    assert aws_expiry.certificate_verdict(days)[0] == status


def test_both_checks_are_in_every_map_and_the_write_ups():
    from engine import aws_finding_detail as F
    for cid in ("R53-07", "IAM-16"):
        assert A.CHECK_SEVERITY[cid] == "HIGH"
        assert set(A.COMPLIANCE_MAP[cid]) == {"PCI-DSS", "HIPAA", "SOC2", "NIST"}
        assert "aws " in A.REMEDIATION_MAP[cid] and F.FINDING_DETAIL[cid]["steps"]


# ── the scanner ────────────────────────────────────────────────────────────────────
class _Rows:
    """The rows a scanner emitted, through the real ``_add`` (so the firing record
    in docs/CHECK_FIRING.md sees them)."""
    def __init__(self, scanner):
        self._s = scanner

    @property
    def rows(self):
        return [(r.status, r.check_id, r.resource, r.message) for r in self._s.results]


def _scanner():
    from test_live_scanner import make_scanner
    s = make_scanner(["IAM"])
    return s, _Rows(s)


def test_the_domain_check_reads_the_registration_record():
    s, rec = _scanner()
    s._domain_expiry("lapsing.example", _in(5), False)
    s._domain_expiry("fine.example", _in(200), False)
    s._domain_expiry("undated.example", None, True)
    assert [(r[0], r[2]) for r in rec.rows] == [
        ("FAIL", "lapsing.example"), ("PASS", "fine.example"), ("WARN", "undated.example")]
    assert all(r[1] == "R53-07" for r in rec.rows)


class _Iam:
    def __init__(self, certs=None, fail=False):
        self.certs, self.fail = certs or [], fail

    def get_paginator(self, op):
        raise RuntimeError("no paginator")

    def list_server_certificates(self):
        if self.fail:
            raise RuntimeError("AccessDenied")
        return {"ServerCertificateMetadataList": self.certs}


def test_iam_certificates_are_judged_and_their_expiry_is_kept():
    s, rec = _scanner()
    s._check_iam_server_certificates(_Iam([
        {"ServerCertificateName": "old", "Arn": "arn:old", "ServerCertificateId": "ASCAOLD",
         "Expiration": _in(-10)},
        {"ServerCertificateName": "soon", "Arn": "arn:soon", "Expiration": _in(7)},
        {"ServerCertificateName": "good", "Arn": "arn:good", "Expiration": _in(300)},
        {"ServerCertificateName": "undated", "Arn": "arn:undated"}]))
    assert [(r[0], r[2]) for r in rec.rows] == [
        ("FAIL", "old"), ("WARN", "soon"), ("PASS", "good"), ("WARN", "undated")]
    # kept under both the ARN and the id CloudFront names an IAM certificate by
    assert set(s._cert_expiry) == {"arn:old", "ASCAOLD", "arn:soon", "arn:good"}


def test_no_certificates_is_info_and_a_denied_listing_is_not_evaluated():
    s, rec = _scanner()
    s._check_iam_server_certificates(_Iam())
    assert rec.rows[0][0] == "INFO"
    s, rec = _scanner()
    s._check_iam_server_certificates(_Iam(fail=True))
    assert rec.rows[0][0] == "WARN" and "NOT EVALUATED" in rec.rows[0][3]


def _fronts():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    for nid, kind, ids in (("lb/a", "LoadBalancer", "arn:soon,arn:good"),
                           ("lb/b", "LoadBalancer", "arn:good,arn:elsewhere"),
                           ("cf/c", "CloudFrontDistribution", "ASCAOLD"),
                           ("lb/d", "LoadBalancer", None)):
        g.add_node(nid, kind, cert_ids=ids)
        g.add_edge("internet", nid, "EXPOSED_TO", ports="443")
    return g


def test_a_front_carries_the_earliest_expiry_among_its_certificates():
    s, _ = _scanner()
    soon, good, old = (int(_in(d).timestamp()) for d in (7, 300, -10))
    s._cert_expiry = {"arn:soon": soon, "arn:good": good, "ASCAOLD": old}
    g = _fronts()
    s._stamp_cert_expiry(g)
    props = {n: g.node(n)["props"] for n in ("lb/a", "lb/b", "cf/c", "lb/d")}
    assert props["lb/a"]["cert_not_after"] == soon and props["lb/a"]["cert_expiry_read"] is True
    # one of its certificates was not read by this scan: not read, never "not expiring"
    assert props["lb/b"]["cert_not_after"] == good and props["lb/b"]["cert_expiry_read"] is False
    assert props["cf/c"]["cert_not_after"] == old
    assert "cert_not_after" not in props["lb/d"] and "cert_expiry_read" not in props["lb/d"]


# ── the surface ────────────────────────────────────────────────────────────────────
def test_the_surface_draws_the_factor_only_against_a_clock():
    s, _ = _scanner()
    now = int(NOW.timestamp())
    s._cert_expiry = {"arn:soon": now + 7 * 86400, "arn:good": now + 300 * 86400,
                      "ASCAOLD": now - 10 * 86400}
    g = _fronts()
    s._stamp_cert_expiry(g)
    by = {a["id"]: a for a in aws_easm.build_surface(g, [], now=now)["assets"]}
    f = {k: [x for x in a["factors"] if x["factor"] == "certificate_expiring"]
         for k, a in by.items()}
    assert "expires in 7 day(s)" in f["lb/a"][0]["evidence"]
    assert "expired 10 day(s) ago" in f["cf/c"][0]["evidence"]
    assert "not from what the endpoint serves" in f["lb/a"][0]["evidence"]
    assert f["lb/b"] == [] and f["lb/d"] == []
    assert by["lb/b"]["certificate"] == {"not_after": now + 300 * 86400, "read": False}
    assert by["lb/d"]["certificate"] is None
    # with no clock nothing is judged
    plain = aws_easm.build_surface(g, [])["assets"]
    assert not any(x["factor"] == "certificate_expiring" for a in plain for x in a["factors"])
