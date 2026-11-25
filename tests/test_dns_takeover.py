"""Takeover-prone public DNS records on Azure and Google Cloud (AZ-DNS-01, GCP-NET-44).

The AWS twin is R53-06. With no DNS lookup and no existence probe (the owner's decision),
a record FAILs only on facts the scan read: it is in a public zone, it points at a name
anyone may claim once it is free, and nothing in the scope holds that name, read whole.

Held here:

* Azure: a CNAME to ``<app>.azurewebsites.net`` (apps and slots) or
  ``<account>.blob.core.windows.net`` no resource in the scope holds FAILs; a held one
  PASSes; other hosts (a static website's ``web.core.windows.net``) are not judged; a
  missing read is NOT EVALUATED and names the refused permission; an unread zone is a
  WARN, never a PASS;
* Google Cloud: a CNAME to ``<bucket>.storage.googleapis.com`` with a dotless bucket no
  project in the scope holds FAILs, one held by any project PASSes; a dotted (domain)
  bucket and ``c.storage.googleapis.com`` need domain verification, so are not judged;
  unread buckets leave the check NOT EVALUATED.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as FA                                                  # noqa: E402
import _fake_gcp as FG                                                    # noqa: E402
import test_azure_dns as AZ                                               # noqa: E402
import test_outward_host_names as HN                                      # noqa: E402
from engine import azure_dns, gcp_checks, gcp_dns                         # noqa: E402
from engine import azure_inventory as AI                                  # noqa: E402
from engine import gcp_inventory as GI                                    # noqa: E402


# ── Azure ──────────────────────────────────────────────────────────────────────────
def _az_rows(snap):
    rows, not_evaluated, denied, _partial = azure_dns.evaluate(snap)
    return {m.rsplit(" | ", 1)[-1]: (st, m) for st, cid, _r, m in rows
            if cid == "AZ-DNS-01"}, not_evaluated, denied


def _az_snap(**kw):
    z = FA.rid(AZ.ZONE, "contoso.com").lower()
    records = AZ._records() + [
        AZ.rs("contoso.com", "files", "CNAME", CNAMERecord={"cname": "stgone.blob.core.windows.net"}),
        AZ.rs("contoso.com", "cdn", "CNAME", CNAMERecord={"cname": "stweb.blob.core.windows.net"}),
    ]
    return AZ._snap(arm={"dns_record_sets": {z: records}}, **kw)


def test_azure_records_at_names_no_one_in_scope_holds_fail():
    rows, _ne, _d = _az_rows(_az_snap())
    assert rows["legacy.contoso.com"][0] == "FAIL"
    assert "no app or deployment slot in this scope holds" in rows["legacy.contoso.com"][1]
    assert rows["files.contoso.com"][0] == "FAIL"
    assert rows["shop.contoso.com"][0] == "PASS"
    assert rows["cdn.contoso.com"][0] == "PASS"
    assert "static.contoso.com" not in rows            # web.core.windows.net: not judged


def test_a_record_at_a_held_deployment_slot_passes():
    rows, _ne, _d = _az_rows(HN._azure_snap())
    assert rows["staging.contoso.com"][0] == "PASS"


def test_azure_missing_reads_are_never_a_pass():
    snap = I_collect_denied("webapp_slots")
    rows, not_evaluated, denied, _partial = azure_dns.evaluate(snap)
    assert [r[0] for r in rows] == ["INFO"] and "NOT EVALUATED" in rows[0][3]
    assert denied == {"AZ-DNS-01": snap.denied["webapp_slots"]}      # the refusal recorded
    assert "AZ-DNS-01" in not_evaluated
    # no zone's record sets could be read: the whole check is NOT EVALUATED
    rows, not_evaluated, _d, _p = azure_dns.evaluate(_az_snap(unavailable=("dns_record_sets",)))
    assert [r[0] for r in rows] == ["INFO"] and "NOT EVALUATED" in rows[0][3]
    assert "AZ-DNS-01" in not_evaluated


def I_collect_denied(query):
    from engine import azure_arm
    snap = AI.collect(FA.FakeResourceGraph(AZ._estate(), deny=(query,)), FA.SCOPE)
    azure_arm.collect(FA.FakeArm({}), snap)
    return snap


def test_no_public_zone_is_info():
    estate = AZ._estate()
    estate["dns_zones"] = [AZ.zone("corp.internal", "Private")]
    rows, _ne, _d, _p = azure_dns.evaluate(AZ._snap(estate=estate, arm={}))
    assert rows == [("INFO", "AZ-DNS-01", FA.SCOPE, "No public DNS zone in scope")]


# ── Google Cloud ───────────────────────────────────────────────────────────────────
def _gcp(estate):
    scan = gcp_checks.evaluate(GI.collect(FG.FakeAssets(estate), FG.ORG_SCOPE,
                                          clock=lambda: FG.COLLECTED_AT))
    return [(r.status, r.message) for r in scan.results if r.check_id == "GCP-NET-44"]


def test_the_fixture_estates_fail_and_pass():
    exposed = _gcp(FG.exposed_estate())
    assert any(st == "FAIL" and "acme-orphaned-assets" in m and "files.old.example.com" in m
               for st, m in exposed)
    hardened = _gcp(FG.hardened_estate())
    assert any(st == "PASS" and "acme-data" in m for st, m in hardened)
    assert not any(st == "FAIL" for st, _m in hardened)


def test_only_a_dotless_bucket_host_is_claimable():
    assert gcp_dns.claimable_bucket("orphan-1.storage.googleapis.com.") == "orphan-1"
    assert gcp_dns.claimable_bucket("www.example.com.storage.googleapis.com") is None
    assert gcp_dns.claimable_bucket("c.storage.googleapis.com.") is None
    estate = FG.hardened_estate()
    estate["dns_record_sets"] = [
        FG.rrset("acme", "www.acme.example.com", "CNAME", ["c.storage.googleapis.com."]),
        FG.rrset("acme", "docs.acme.example.com", "CNAME",
                 ["docs.acme.example.com.storage.googleapis.com."]),
    ]
    rows = _gcp(estate)
    # both need domain verification: neither record is judged
    assert not any("docs.acme.example.com" in m or "www.acme.example.com" in m
                   for _st, m in rows)
    assert "FAIL" not in {st for st, _m in rows}
    assert any(st == "PASS" and m.endswith("| acme.example.com") for st, m in rows)


def test_a_bucket_held_by_another_project_in_scope_passes():
    estate = FG.hardened_estate()
    estate["buckets"].append(FG.in_project(FG.bucket("shared-assets"), FG.DEV))
    estate["dns_record_sets"] = [FG.rrset("acme", "cdn.acme.example.com", "CNAME",
                                          ["shared-assets.storage.googleapis.com."])]
    rows = _gcp(estate)
    assert any(st == "PASS" and "shared-assets" in m for st, m in rows)


def test_unread_buckets_leave_it_not_evaluated():
    scan = gcp_checks.evaluate(GI.collect(FG.FakeAssets(FG.exposed_estate(), deny=("buckets",)),
                                          FG.ORG_SCOPE, clock=lambda: FG.COLLECTED_AT))
    rows = [r for r in scan.results if r.check_id == "GCP-NET-44"]
    assert rows and all(r.status == "INFO" and "NOT EVALUATED" in r.message for r in rows)
