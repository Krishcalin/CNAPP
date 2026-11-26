"""A fake OCI Identity API for the Oracle Cloud tests: deterministic, offline, able to refuse
or fail any read, and to fail one user's key read. Rows are in the shape
``oci.util.to_dict`` gives the SDK's models (snake_case keys, RFC 3339 times)."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from engine.cnapp_collect import ReadDenied, ReadUnavailable
from engine.oracle_inventory import READS

TENANCY = "ocid1.tenancy.oc1..aaaaaaaatenancy0001"
SCOPE = f"oracle.tenancy.{TENANCY}"
COLLECTED_AT = 1_767_225_600.0    # 2026-01-01T00:00:00Z


def user(name: str, *, console: Optional[bool] = True, mfa: Optional[bool] = False,
         federated: bool = False, state: str = "ACTIVE") -> dict:
    caps = {} if console is None else {"can_use_console_password": console}
    out = {"id": f"ocid1.user.oc1..{name}", "name": name, "compartment_id": TENANCY,
           "lifecycle_state": state, "capabilities": caps,
           "identity_provider_id": "ocid1.saml2idp.oc1..idp" if federated else None}
    if mfa is not None:
        out["is_mfa_activated"] = mfa
    return out


def api_key(user_name: str, created: Optional[str], *, state: str = "ACTIVE",
            n: int = 1) -> dict:
    return {"key_id": f"{TENANCY}/ocid1.user.oc1..{user_name}/aa:bb:{n:02d}",
            "fingerprint": f"aa:bb:{n:02d}", "user_id": f"ocid1.user.oc1..{user_name}",
            "time_created": created, "lifecycle_state": state}


PROD = "ocid1.compartment.oc1..prod"
REGION = "us-ashburn-1"
AD = "Uocm:US-ASHBURN-AD-1"
HELD_IP = "129.146.10.10"
ZONE_ID = "ocid1.dns-zone.oc1..acme"


def rule(source: str, protocol: str = "6", ports=None, source_type: str = "CIDR_BLOCK") -> dict:
    out = {"source": source, "protocol": protocol, "source_type": source_type,
           "is_stateless": False}
    if ports is not None:
        out["tcp_options"] = {"destination_port_range": {"min": ports[0], "max": ports[1]}}
    return out


def security_list(name: str, *rules, state: str = "AVAILABLE") -> dict:
    return {"id": f"ocid1.securitylist.oc1..{name}", "display_name": name,
            "compartment_id": PROD, "lifecycle_state": state,
            "ingress_security_rules": list(rules), "egress_security_rules": []}


def bucket(name: str, access) -> dict:
    out = {"name": name, "namespace": "acmens", "compartment_id": PROD,
           "id": f"ocid1.bucket.oc1..{name}"}
    if access is not None:
        out["public_access_type"] = access
    return out


def estate() -> Dict[str, object]:
    return {
        "regions": [{"region_name": REGION, "region_key": "IAD", "status": "READY",
                     "is_home_region": True},
                    {"region_name": "eu-frankfurt-1", "region_key": "FRA",
                     "status": "IN_PROGRESS", "is_home_region": False}],
        "security_lists": {
            (REGION, PROD): [
                security_list("open-ssh", rule("0.0.0.0/0")),                 # all TCP ports
                security_list("open-rdp", rule("::/0", ports=(3000, 4000))),  # 3389 in range
                security_list("narrow", rule("10.0.0.0/8"), rule("0.0.0.0/0", ports=(443, 443))),
                security_list("gateway", rule("oci-iad-objectstorage", protocol="all",
                                              source_type="SERVICE_CIDR_BLOCK")),
                security_list("gone", rule("0.0.0.0/0", protocol="all"), state="TERMINATED")],
        },
        "buckets": {(REGION, PROD): [{"name": "public-site"}, {"name": "private-data"},
                                      {"name": "odd"}]},
        "bucket_details": {"public-site": bucket("public-site", "ObjectRead"),
                           "private-data": bucket("private-data", "NoPublicAccess"),
                           "odd": bucket("odd", None)},
        "cloud_guard": {"status": "DISABLED", "reporting_region": None},
        "ads": {REGION: [{"name": AD, "id": "ocid1.availabilitydomain.oc1..ad1"}]},
        "public_ips": {(REGION, "REGION", PROD, ""): [{"ip_address": HELD_IP,
                                                       "lifetime": "RESERVED"}],
                       (REGION, "AVAILABILITY_DOMAIN", PROD, AD): [
                           {"ip_address": "129.146.10.11", "lifetime": "EPHEMERAL"},
                           {"ip_address": "10.0.0.5", "lifetime": "EPHEMERAL"}]},
        "zones": {PROD: [{"id": ZONE_ID, "name": "acme.example.com", "scope": "GLOBAL",
                          "zone_type": "PRIMARY"},
                         {"id": "ocid1.dns-zone.oc1..private", "name": "corp.internal",
                          "scope": "PRIVATE", "zone_type": "PRIMARY"}]},
        "zone_records": {ZONE_ID: [
            {"domain": "www.acme.example.com", "rtype": "A", "rdata": HELD_IP},
            {"domain": "old.acme.example.com", "rtype": "A", "rdata": "129.146.99.99"},
            {"domain": "acme.example.com", "rtype": "NS", "rdata": "ns1.p68.dns.oraclecloud.net."}]},
        "compartments": [{"id": "ocid1.compartment.oc1..prod", "name": "prod",
                          "compartment_id": TENANCY, "lifecycle_state": "ACTIVE"}],
        "users": [user("alice", console=True, mfa=False),          # FAIL
                  user("bob", console=True, mfa=True),             # PASS
                  user("svc-ci", console=False, mfa=False),        # PASS: no console
                  user("fed", federated=True),                     # INFO: federated
                  user("unknown", console=None),                   # WARN: unstated
                  user("gone", state="INACTIVE")],                 # not judged
        "keys": {
            "ocid1.user.oc1..svc-ci": [api_key("svc-ci", "2025-06-01T00:00:00+00:00", n=1),  # FAIL
                                       api_key("svc-ci", "2025-12-20T00:00:00+00:00", n=2),  # PASS
                                       api_key("svc-ci", "2024-01-01T00:00:00+00:00", n=3,
                                               state="INACTIVE")],                         # skipped
            "ocid1.user.oc1..bob": [api_key("bob", None, n=4)],                             # WARN
        },
    }


class FakeIdentity:
    """``engine/oracle_inventory.IdentitySource`` over a scripted estate."""

    def __init__(self, data: Optional[dict] = None, *, deny: Iterable[str] = (),
                 unavailable: Iterable[str] = (), fail_keys_for: Iterable[str] = (),
                 fail_targets: Iterable[str] = ()):
        self.data = data if data is not None else estate()
        self.deny, self.unavailable = set(deny), set(unavailable)
        self.fail_keys_for = set(fail_keys_for)
        #: "<read>:<compartment>" pairs whose regional read fails
        self.fail_targets = set(fail_targets)
        self.calls: List[str] = []

    def _gate(self, read: str):
        self.calls.append(read)
        if read in self.deny:
            raise ReadDenied(READS[read].permission, "scripted")
        if read in self.unavailable:
            raise ReadUnavailable("scripted")

    def list_compartments(self, tenancy: str) -> List[dict]:
        self._gate("compartments")
        return list(self.data.get("compartments", []))

    def list_users(self, tenancy: str) -> List[dict]:
        self._gate("users")
        return list(self.data.get("users", []))

    def list_api_keys(self, user_id: str) -> List[dict]:
        self._gate("api_keys")
        if user_id in self.fail_keys_for:
            raise ReadUnavailable("scripted")
        return list((self.data.get("keys") or {}).get(user_id, []))

    def list_region_subscriptions(self, tenancy: str) -> List[dict]:
        self._gate("regions")
        return list(self.data.get("regions", []))

    def list_security_lists(self, region: str, compartment: str) -> List[dict]:
        self._gate("security_lists")
        if f"security_lists:{compartment}" in self.fail_targets:
            raise ReadUnavailable("scripted")
        return list((self.data.get("security_lists") or {}).get((region, compartment), []))

    def get_namespace(self, region: str) -> str:
        return "acmens"

    def list_buckets(self, region: str, namespace: str, compartment: str) -> List[dict]:
        self._gate("buckets")
        return list((self.data.get("buckets") or {}).get((region, compartment), []))

    def get_bucket(self, region: str, namespace: str, name: str) -> dict:
        self._gate("bucket_details")
        return dict((self.data.get("bucket_details") or {})[name])

    def get_cloud_guard_configuration(self, region: str, tenancy: str) -> dict:
        self._gate("cloud_guard")
        return dict(self.data.get("cloud_guard") or {})

    def list_availability_domains(self, region: str, tenancy: str) -> List[dict]:
        self._gate("availability_domains")
        return list((self.data.get("ads") or {}).get(region, []))

    def list_public_ips(self, region: str, scope: str, compartment: str,
                        availability_domain: str = "") -> List[dict]:
        self._gate("public_ips_ad" if scope == "AVAILABILITY_DOMAIN" else "public_ips_regional")
        return list((self.data.get("public_ips") or {}).get(
            (region, scope, compartment, availability_domain), []))

    def list_zones(self, region: str, compartment: str) -> List[dict]:
        self._gate("dns_zones")
        return list((self.data.get("zones") or {}).get(compartment, []))

    def get_zone_records(self, region: str, zone_id: str) -> List[dict]:
        self._gate("dns_records")
        return list((self.data.get("zone_records") or {}).get(zone_id, []))
