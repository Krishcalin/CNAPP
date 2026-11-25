"""More host names in the outward view (attack surface feature 6, follow-up).

Held here:

* Azure deployment slots are their own Resource Graph query (microsoft.web/sites/slots,
  Microsoft.Web/sites/slots/read), so the App Service checks do not judge them; a record
  at a slot's host name is scanned;
* a Cloud Storage record (a CNAME to c.storage.googleapis.com, whose name is the bucket's,
  or to BUCKET.storage.googleapis.com) is scanned when a Google Cloud scan holds the
  bucket, and "cloud not held" only when every Google Cloud scan listed its buckets whole;
* buckets that were not listed, an older scan with no bucket list, or a set with no
  Google Cloud scan leave it NOT ESTABLISHED, never "not held".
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
import test_gcp_dns as GD                                                 # noqa: E402
from engine import azure_checks, azure_dns, gcp_dns                       # noqa: E402
from engine import azure_inventory as AI                                  # noqa: E402
from engine import cnapp_outward as W                                     # noqa: E402

SLOT_HOST = "shop-staging.azurewebsites.net"


# ── Azure deployment slots ─────────────────────────────────────────────────────────
def _azure_snap():
    estate = AZ._estate()
    estate["webapp_slots"] = [FA._row("Microsoft.Web/sites/slots", "shop/staging",
                                      properties={"defaultHostName": SLOT_HOST,
                                                  "hostNames": [SLOT_HOST],
                                                  "enabledHostNames": [SLOT_HOST]})]
    z = FA.rid(AZ.ZONE, "contoso.com").lower()
    records = AZ._records() + [AZ.rs("contoso.com", "staging", "CNAME",
                                     CNAMERecord={"cname": SLOT_HOST})]
    return AZ._snap(estate=estate, arm={"dns_record_sets": {z: records}})


def test_the_slot_query_is_its_own_and_the_app_checks_do_not_read_it():
    q = AI.QUERIES["webapp_slots"]
    assert q.types == ("microsoft.web/sites/slots",) and q.table == "resources"
    assert q.action == "Microsoft.Web/sites/slots/read"
    assert AI.QUERIES["webapp"].types == ("microsoft.web/sites",)
    assert all(fam != "webapp_slots" for fam, _fn in azure_checks.CHECKS.values())


def test_a_record_at_a_deployment_slot_is_scanned():
    snap = _azure_snap()
    assert SLOT_HOST in azure_dns.held_public(snap)["hosts"]
    v = W.view({FA.SCOPE: AZ._payload(snap)}, [])
    assert "staging.contoso.com" not in {r["name"] for r in v["records"]}
    assert any("App Service apps, their deployment slots and the storage accounts" in x
               for x in v["coverage"]["limits"])


# ── Cloud Storage behind a custom domain ───────────────────────────────────────────
def _gcp_estate():
    estate = GD._estate()
    estate["buckets"] = [FG.bucket("static.example.com"), FG.bucket("assets-prod")]
    estate["dns_record_sets"] += [
        GD.rrset(GD.PUBLIC_NUM, "static.example.com", "CNAME", ["c.storage.googleapis.com."]),
        GD.rrset(GD.PUBLIC_NUM, "gone.example.com", "CNAME", ["c.storage.googleapis.com."]),
        GD.rrset(GD.PUBLIC_NUM, "cdn.example.com", "CNAME",
                 ["assets-prod.storage.googleapis.com."]),
    ]
    return estate


def _rows(payload):
    return {r["name"]: r for r in W.view({FG.ORG_SCOPE: payload}, [])["records"]}


def test_a_cloud_storage_record_is_matched_to_its_bucket():
    snap = GD._snap(_gcp_estate())
    hp = gcp_dns.held_public(snap)
    assert hp["buckets"] == ["assets-prod", "static.example.com"] and hp["buckets_read"] is True
    rows = _rows(GD._payload(snap))
    assert "static.example.com" not in rows and "cdn.example.com" not in rows
    assert rows["gone.example.com"]["class"] == "cloud_not_held"
    assert rows["gone.example.com"]["provider"] == "gcp"
    assert rows["gone.example.com"]["why"] == \
        "no scanned project holds a Cloud Storage bucket named gone.example.com"


def test_unlisted_buckets_never_make_a_bucket_not_held():
    snap = GD._snap(_gcp_estate(), deny=("buckets",))
    assert gcp_dns.held_public(snap)["buckets_read"] is False
    row = _rows(GD._payload(snap))["gone.example.com"]
    assert row["class"] == "cloud_unmatched" and "not established" in row["why"]


def test_an_older_scan_with_no_bucket_list_is_not_whole():
    p = GD._payload(GD._snap(_gcp_estate()))
    del p["held_public"]["buckets_read"]
    assert _rows(p)["gone.example.com"]["class"] == "cloud_unmatched"


def test_a_set_with_no_google_cloud_scan_does_not_say_not_held():
    cls, prov, why = W.classify("gone.example.com", "c.storage.googleapis.com.", set(),
                                W.held({}))
    assert (cls, prov) == ("cloud_unmatched", "gcp") and "not established" in why
