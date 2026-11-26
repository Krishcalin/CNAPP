"""Oracle Cloud (OCI), first slice: the Identity reads, OCI-IAM-01 and OCI-IAM-02, the
plugin, and the client factory (no network: ``tests/conftest.py`` refuses it).

Held here:

* each read names the permission Oracle's IAM policy reference gives its operation
  (ListCompartments COMPARTMENT_INSPECT, ListUsers USER_INSPECT, ListApiKeys USER_READ);
* OCI-IAM-01: a console-password user without MFA FAILs; MFA on, or no console password,
  PASSes; a federated user is INFO; an unstated field is a WARN, never a PASS;
* OCI-IAM-02: an active key older than 90 days FAILs; a younger one PASSes; an inactive
  key is not judged; no creation time, or no scan time, is a WARN;
* a refused or failed read leaves its checks NOT EVALUATED and names the permission; one
  user's failed key read is that user's WARN and a partial read;
* only a tenancy is scanned; the plugin is registered, probes and scans through the hub's
  serializer; an unsupported auth method is refused;
* the client builds the Identity endpoint from engine/cnapp_endpoints, validates the API
  key's config before any request, and maps OCI's refusals (401, 403, 404
  NotAuthorizedOrNotFound) to a denial, 429 to throttled, the rest to unavailable.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_oracle as F                                                  # noqa: E402
from engine import aws_checkdef as D                                      # noqa: E402
from engine import oracle_checks as C                                     # noqa: E402
from engine import oracle_inventory as I                                  # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable  # noqa: E402
from engine.cnapp_provider import ScanRequest                             # noqa: E402
from test_nested_scope_scans import svc                                  # noqa: E402,F401 (fixture)


def _scan(**fake):
    snap = I.collect(F.FakeIdentity(**fake), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap)


def _rows(scan, cid):
    return {r.message.rsplit(" | ", 1)[-1]: r.status for r in scan.results if r.check_id == cid}


# ── the reads ──────────────────────────────────────────────────────────────────────
def test_each_read_names_oracles_documented_permission():
    assert {n: (r.operation, r.permission) for n, r in I.READS.items()} == {
        "compartments": ("ListCompartments", "inspect compartments"),
        "users": ("ListUsers", "inspect users"),
        "api_keys": ("ListApiKeys", "read users"),
        "regions": ("ListRegionSubscriptions", "inspect tenancies"),
        "security_lists": ("ListSecurityLists", "inspect security-lists"),
        "buckets": ("ListBuckets", "inspect buckets"),
        "bucket_details": ("GetBucket", "read buckets"),
        "cloud_guard": ("GetCloudGuard", "inspect cloud-guard-config"),
        "availability_domains": ("ListAvailabilityDomains", "inspect compartments"),
        "public_ips_regional": ("ListPublicIps", "read public-ips"),
        "public_ips_ad": ("ListPublicIps", "inspect private-ips"),
        "dns_zones": ("ListZones", "inspect dns-zones"),
        "dns_records": ("GetZoneRecords", "read dns-records")}
    assert I.READS["dns_records"].grants == ("read dns-records", "read dns-zones")
    assert set(C.DEFS) == set(D.for_provider("oracle"))
    assert all(d.id.startswith("OCI-") and d.remediation.startswith("oci ")
               for d in C.DEFS.values())


def test_only_a_tenancy_is_scanned():
    assert I.tenancy_of(F.SCOPE) == F.TENANCY
    with pytest.raises(ValueError, match="tenancy"):
        I.tenancy_of("oracle.compartment.ocid1.compartment.oc1..prod")


# ── the checks ─────────────────────────────────────────────────────────────────────
def test_mfa_for_console_users():
    rows = _rows(_scan(), "OCI-IAM-01")
    assert rows == {"alice": "FAIL", "bob": "PASS", "svc-ci": "PASS", "fed": "INFO",
                    "unknown": "WARN"}                 # "gone" is inactive: not judged


def test_api_key_age():
    scan = _scan()
    by = [(r.status, r.message) for r in scan.results if r.check_id == "OCI-IAM-02"]
    assert sorted(st for st, _m in by) == ["FAIL", "PASS", "WARN"]
    assert any(st == "FAIL" and "214 days old" in m for st, m in by)
    snap = I.collect(F.FakeIdentity(), F.SCOPE, clock=lambda: 0)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "OCI-IAM-02"} == {"WARN"}


def test_a_refused_user_list_is_not_evaluated_and_names_the_permission():
    scan = _scan(deny=["users"])
    for cid in ("OCI-IAM-01", "OCI-IAM-02"):
        (r,) = [r for r in scan.results if r.check_id == cid]
        assert r.status == "INFO" and r.message.startswith("NOT EVALUATED")
    assert "inspect users" in scan._coverage.not_enumerable.values()
    assert not scan._coverage.complete


def test_refused_keys_cost_only_the_key_check():
    scan = _scan(deny=["api_keys"])
    assert scan.snapshot.denied["api_keys"] == "read users"
    (r,) = [r for r in scan.results if r.check_id == "OCI-IAM-02"]
    assert r.status == "INFO" and "NOT EVALUATED" in r.message
    assert _rows(scan, "OCI-IAM-01")["alice"] == "FAIL"


def test_one_users_failed_key_read_is_that_users_warn():
    scan = _scan(fail_keys_for=["ocid1.user.oc1..bob"])
    assert "1 of" in scan.snapshot.partial["api_keys"]
    assert any(r.status == "WARN" and r.message.endswith("| bob") and "not established" in r.message
               for r in scan.results if r.check_id == "OCI-IAM-02")


# ── the regional checks ────────────────────────────────────────────────────────────
def test_security_lists_open_to_the_internet():
    scan = _scan()
    ssh, rdp = _rows(scan, "OCI-NET-01"), _rows(scan, "OCI-NET-02")
    # a TCP rule with no port options is every port; a range covering 3389 is RDP
    assert ssh == {"open-ssh": "FAIL", "open-rdp": "PASS", "narrow": "PASS", "gateway": "PASS"}
    assert rdp == {"open-ssh": "FAIL", "open-rdp": "FAIL", "narrow": "PASS", "gateway": "PASS"}
    # only READY regions are read; the root and the active compartment, once each
    assert len(scan.snapshot.rows["security_lists"]) == 2


def test_public_buckets():
    assert _rows(_scan(), "OCI-OBJ-01") == {"public-site": "FAIL", "private-data": "PASS",
                                             "odd": "WARN"}


def test_unlisted_regions_leave_every_regional_check_not_evaluated():
    scan = _scan(deny=["regions"])
    for cid in ("OCI-NET-01", "OCI-NET-02", "OCI-OBJ-01"):
        (r,) = [r for r in scan.results if r.check_id == cid]
        assert r.status == "INFO" and "NOT EVALUATED" in r.message
    assert "inspect tenancies" in scan._coverage.not_enumerable.values()


def test_one_compartment_that_fails_is_its_own_warn():
    scan = _scan(fail_targets=[f"security_lists:{F.PROD}"])
    assert "1 of 2" in scan.snapshot.partial["security_lists"]
    warns = [r for r in scan.results if r.check_id == "OCI-NET-01" and r.status == "WARN"]
    assert warns and F.PROD in warns[0].message


def test_unlisted_compartments_still_read_the_root_and_say_so():
    scan = _scan(deny=["compartments"])
    assert "only the root compartment" in scan.snapshot.partial["security_lists"]
    assert len(scan.snapshot.rows["security_lists"]) == 1


# ── slice 3: Cloud Guard, and what the outward view joins ──────────────────────────
def test_cloud_guard_off_fails():
    (r,) = [r for r in _scan().results if r.check_id == "OCI-MON-01"]
    assert r.status == "FAIL" and "not enabled" in r.message
    on = F.estate()
    on["cloud_guard"] = {"status": "ENABLED", "reporting_region": "us-ashburn-1"}
    (r,) = [r for r in _scan(data=on).results if r.check_id == "OCI-MON-01"]
    assert r.status == "PASS"


def test_the_scan_holds_its_public_addresses_and_dns_records():
    scan = _scan()
    hp = scan.held_public
    assert hp["provider"] == "oracle" and hp["read"] is True
    assert hp["addresses"] == ["129.146.10.10", "129.146.10.11"]      # the private one is not
    inv = scan.dns_inventory
    assert inv["read"] is True and inv["zones"] == ["acme.example.com"] and inv["gaps"] == []
    assert {r["name"]: r["targets"] for r in inv["records"]} == {
        "old.acme.example.com": ["129.146.99.99"], "www.acme.example.com": [F.HELD_IP]}


def test_an_unread_public_ip_list_is_never_whole():
    hp = _scan(deny=["public_ips_ad"]).held_public
    assert hp["read"] is False and "availability-domain public IPs" in hp["gaps"][0]


def test_the_outward_view_joins_oracle_records_and_addresses():
    from engine import cnapp_outward as W
    from hub.cnapp_service import serialize_scanner
    p = serialize_scanner(_scan())
    rows = {r["name"]: r for r in W.view({F.SCOPE: p}, [])["records"]}
    assert "www.acme.example.com" not in rows                     # held: counted
    assert rows["old.acme.example.com"]["class"] == "address_not_held"
    denied = serialize_scanner(_scan(deny=["public_ips_regional"]))
    rows = {r["name"]: r for r in W.view({F.SCOPE: denied}, [])["records"]}
    assert rows["old.acme.example.com"]["class"] == "address_not_established"


def test_the_probe_names_every_refused_grant_in_the_words_the_console_parses():
    from providers import oracle_plugin as P
    s = P.open_session(_conn(), lambda ref: "", identity=F.FakeIdentity(
        deny=["dns_zones", "public_ips_regional"]))
    out = P.PROVIDER.probe(s)
    assert out["healthy"] is False
    assert out["detail"] == ("the key cannot read public-ips, inspect dns-zones; apply the "
                             "policy in deploy/oracle/README.md")
    ok = P.PROVIDER.probe(P.open_session(_conn(), lambda ref: "", identity=F.FakeIdentity()))
    assert ok["healthy"] is True and "were not probed" in ok["detail"]


# ── the plugin ─────────────────────────────────────────────────────────────────────
def _conn(**over):
    return {"provider": "oracle", "environment": "oc1", "root_scope_uid": F.SCOPE,
            "auth_method": "api_key", "credential_ref": "secretsmanager://oci/key",
            "trust_binding": {"user_ocid": "ocid1.user.oc1..scanner",
                              "fingerprint": ":".join(["ab"] * 16), "region": "us-ashburn-1"},
            **over}


def test_the_plugin_is_registered_and_scans_through_the_hub_serializer():
    from hub import cnapp_service
    from hub.cnapp_service import serialize_scanner
    from providers import oracle_plugin as P
    assert cnapp_service.provider_registry().for_scope(F.SCOPE) is P.PROVIDER
    session = P.open_session(_conn(), lambda ref: "", identity=F.FakeIdentity())
    out = serialize_scanner(P.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE)))
    assert out["account"] == F.SCOPE and out["summary"]["FAIL"] >= 2
    assert {e["check_id"] for e in out["finding_catalog"]} == set(C.DEFS)
    assert P.PROVIDER.probe(session)["healthy"] is True
    denied = P.open_session(_conn(), lambda ref: "", identity=F.FakeIdentity(deny=["compartments"]))
    assert P.PROVIDER.probe(denied)["healthy"] is False


def test_an_unsupported_auth_method_is_refused_and_classified():
    from providers import oracle_plugin as P
    with pytest.raises(P.OracleConnectionError, match="not supported yet"):
        P.open_session(_conn(auth_method="instance_principal"), lambda ref: "")
    assert P.PROVIDER.classify_error(ReadDenied("inspect users", "x")) == "unauthorized"
    assert P.PROVIDER.classify_error(ReadUnavailable("x")) == "transient"


# ── the client factory, offline ────────────────────────────────────────────────────
def _pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def test_the_client_validates_the_key_and_pins_the_endpoint():
    pytest.importorskip("oci")
    from providers import oracle_client as OC
    trust = _conn()["trust_binding"]
    cfg = OC.config(F.TENANCY, trust, _pem())
    src = OC.IdentitySource(cfg, "oc1")
    # the SDK appends its API version path to the host it was given
    assert src._client.base_client.endpoint.startswith(
        "https://identity.us-ashburn-1.oci.oraclecloud.com/")
    for bad in ({**trust, "fingerprint": "nope"}, {**trust, "region": "evil.com/x"},
                {**trust, "user_ocid": "alice"}):
        with pytest.raises(OC.OracleClientError):
            OC.config(F.TENANCY, bad, _pem())
    with pytest.raises(OC.OracleClientError):
        OC.config(F.TENANCY, trust, "not a key")
    assert OC.endpoint("oc1", "eu-frankfurt-1", "iaas") == "https://iaas.eu-frankfurt-1.oraclecloud.com"
    assert OC.endpoint("oc4", "uk-gov-london-1", "objectstorage") == \
        "https://objectstorage.uk-gov-london-1.oraclegovcloud.uk"


def test_oci_refusals_map_to_a_denial():
    oci = pytest.importorskip("oci")
    from providers import oracle_client as OC

    def raising(status, code):
        def fn():
            raise oci.exceptions.ServiceError(status, code, {}, "scripted")
        return fn
    with pytest.raises(ReadDenied) as e:
        OC._call("users", raising(404, "NotAuthorizedOrNotFound"))
    assert e.value.action == "inspect users"
    with pytest.raises(ReadThrottled):
        OC._call("users", raising(429, "TooManyRequests"))
    with pytest.raises(ReadUnavailable):
        OC._call("users", raising(500, "InternalServerError"))


# ── onboarding (POST /connections/oracle) ──────────────────────────────────────────
_PEM = "-----BEGIN PRIVATE KEY-----\nNOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n"


def _body(**over):
    return {"tenancy_ocid": F.TENANCY, "user_ocid": "ocid1.user.oc1..aaaaaaaascanner",
            "fingerprint": ":".join(["AB"] * 16), "region": "us-ashburn-1",
            "private_key_pem": _PEM, **over}


def test_connecting_a_tenancy_stores_the_key_behind_a_reference(svc):
    out = svc.connect_oracle(_body(), workspace_id="ws-a")
    assert out["root_scope_uid"] == F.SCOPE and out["auth_method"] == "api_key"
    # the API says a credential is set, never where it points
    assert out["credential_configured"] is True and out["credential_class"] == "asymmetric"
    assert out["trust_binding"] == {"user_ocid": "ocid1.user.oc1..aaaaaaaascanner",
                                    "fingerprint": ":".join(["ab"] * 16),
                                    "region": "us-ashburn-1"}
    assert "NOT-A-REAL-KEY" not in repr(out)
    from hub import cnapp_scopes
    with pytest.raises(cnapp_scopes.ScopeConflict):
        svc.connect_oracle(_body(), workspace_id="ws-a")


@pytest.mark.parametrize("over, says", [
    ({"fingerprint": "nope"}, "fingerprint"),
    ({"tenancy_ocid": "ocid1.compartment.oc1..aaaa"}, "tenancy OCID"),
    ({"private_key_pem": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n"}, "passphrase"),
    ({"region": "evil.com/x"}, "region"),
    ({"environment": "oc9"}, "environment"),
])
def test_bad_connection_fields_are_refused_before_anything_is_stored(svc, over, says):
    with pytest.raises(ValueError, match=says):
        svc.connect_oracle(_body(**over), workspace_id="ws-a")
    assert svc.scopes.get_scope(F.SCOPE) is None

def test_the_console_and_the_guide_ask_for_exactly_the_grants_the_scan_reads_with():
    """frontend/src/lib/oracleOnboarding.ts and deploy/oracle/README.md show the policy to
    apply. Every permission a read declares is in both, and nothing else is."""
    import re
    root = os.path.dirname(HERE)
    ts = open(os.path.join(root, "frontend", "src", "lib", "oracleOnboarding.ts"),
              encoding="utf-8").read()
    readme = open(os.path.join(root, "deploy", "oracle", "README.md"), encoding="utf-8").read()
    want = {g for r in I.READS.values() for g in r.grants}
    in_ts = set(re.findall(r"'((?:inspect|read) [a-z-]+)'", ts))
    in_readme = set(re.findall(r"to ((?:inspect|read) [a-z-]+) in tenancy", readme))
    assert in_ts == want and in_readme == want, (in_ts ^ want, in_readme ^ want)
