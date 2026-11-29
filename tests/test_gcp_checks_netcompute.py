"""engine/gcp_checks_network + engine/gcp_checks_compute, the second tranche (GCP-NET-18..43,
GCP-VM-13..38): every check in front of a configured, a misconfigured and an unstated
resource, the three project checks over crafted estates, and the tables the firewall
port-family checks are built from.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_netcompute as X                                     # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402
from engine import gcp_checks_compute as VM, gcp_checks_network as NET   # noqa: E402

NET_IDS = [f"GCP-NET-{n}" for n in range(18, 44)]
VM_IDS = [f"GCP-VM-{n}" for n in range(13, 39)]
RECENT = "2025-12-20T00:00:00Z"          # 12 days before F.COLLECTED_AT
OLD = "2024-01-01T00:00:00Z"


def _project(cid, rows_by_family):
    """Run a PROJECT check over rows of several families for the fixture project."""
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={k: list(v) for k, v in rows_by_family.items()},
                      projects=[F.PROJECT], collected_at=F.COLLECTED_AT,
                      ancestors={F.PROJECT: [f"organizations/{F.ORG}"]})
    return [(r.resource, r.status, r.message) for r in C.evaluate(snap).results if r.check_id == cid]


def _verdict(cid, row, *, collected_at=F.COLLECTED_AT):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      collected_at=collected_at)
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    rec = I.normalize(snap)[family][0]
    return C.CHECKS[cid][1](rec)[0]


def _bare(asset_type, path, data=None, **kw):
    return F.asset(asset_type, f"//compute.googleapis.com/x/{path}", data if data is not None else {}, **kw)


BARE_FW = _bare("compute.googleapis.com/Firewall", "firewalls/f", {"name": "f"})
BARE_VM = _bare("compute.googleapis.com/Instance", "instances/v", {"name": "v"})
BARE_TPL = _bare("compute.googleapis.com/InstanceTemplate", "instanceTemplates/t", {"name": "t"})
BARE_PROJECT = _bare("compute.googleapis.com/Project", "projects/p", {"name": "p"})
BARE_DISK = _bare("compute.googleapis.com/Disk", "disks/d", {"name": "d"})
BARE_SNAP = _bare("compute.googleapis.com/Snapshot", "snapshots/s", {"name": "s"})
BARE_IMAGE = _bare("compute.googleapis.com/Image", "images/i", {"name": "i"})
BARE_IMAGE_IAM = _bare("compute.googleapis.com/Image", "images/i", iam={})
BARE_BACKEND = _bare("compute.googleapis.com/BackendService", "backendServices/b", {"name": "b"})
BARE_FWD = _bare("compute.googleapis.com/ForwardingRule", "forwardingRules/r", {"name": "r"})
BARE_POLICY = _bare("compute.googleapis.com/FirewallPolicy", "firewallPolicies/p", {"shortName": "p"})
BARE_ARMOR = _bare("compute.googleapis.com/SecurityPolicy", "securityPolicies/a", {"name": "a", "type": "CLOUD_ARMOR"})
BARE_CUSTOM_SSL = _bare("compute.googleapis.com/SslPolicy", "sslPolicies/s", {"name": "s", "profile": "CUSTOM"})
BARE_SSL_PROXY = _bare("compute.googleapis.com/TargetSslProxy", "targetSslProxies/p", {"name": "p"})
BARE_ZONE = _bare("dns.googleapis.com/ManagedZone", "managedZones/z", {"name": "z"})

INET_443 = X.fw("f", sources=X.INTERNET, allowed=X.TCP_443, target_tags=("web",))

CASES = [
    # id, configured row, misconfigured row, unstated row (None when the family has no unstated shape)
    ("GCP-NET-18", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.TCP_443), BARE_FW),
    ("GCP-NET-19", X.fw("f", direction="EGRESS", dests=X.INTERNET, allowed=X.TCP_443),
     X.fw("f", direction="EGRESS", allowed=X.ALL), X.fw("f", direction="EGRESS", allowed=None)),
    ("GCP-NET-20", X.fw("allow-icmp", allowed=({"IPProtocol": "icmp"},)),
     X.fw("default-allow-icmp", sources=X.INTERNET, allowed=({"IPProtocol": "icmp"},)), None),
    ("GCP-NET-21", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("3306")), BARE_FW),
    ("GCP-NET-22", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("5900")), BARE_FW),
    ("GCP-NET-23", INET_443, X.fw("f", sources=("::/0",), allowed=X.tcp("10250")), BARE_FW),
    ("GCP-NET-24", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("2375")), BARE_FW),
    ("GCP-NET-25", INET_443, X.fw("f", sources=X.INTERNET, allowed=({"IPProtocol": "udp", "ports": ["53"]},)), BARE_FW),
    ("GCP-NET-26", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("445")), BARE_FW),
    ("GCP-NET-27", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("80")), BARE_FW),
    ("GCP-NET-28", INET_443, X.fw("f", sources=X.INTERNET, allowed=X.tcp("8000-9000")), BARE_FW),
    ("GCP-NET-29", X.fw("f", sources=("10.0.0.0/8",), allowed=X.TCP_443),
     X.fw("f", sources=("10.128.0.0/9",), allowed=X.ALL), BARE_FW),
    ("GCP-NET-30", X.firewall_policy("p", X.policy_rule(1000, src=X.INTERNET)),
     X.firewall_policy("p", X.policy_rule(1000, src=X.INTERNET, l4=({"ipProtocol": "tcp", "ports": ["22"]},))),
     BARE_POLICY),
    ("GCP-NET-31", X.router("r"), X.router("r", nat_logging=False), None),
    ("GCP-NET-33", X.forwarding_rule("r"),
     X.forwarding_rule("r", scheme="EXTERNAL", target_kind="targetPools", port_range="22-22", global_=False),
     BARE_FWD),
    ("GCP-NET-34", X.backend("b"), X.backend("b", logging=False), BARE_BACKEND),
    ("GCP-NET-35", X.backend("b"), X.backend("b", iap=False), BARE_BACKEND),
    ("GCP-NET-36", X.ssl_proxy("p"), X.ssl_proxy("p", policy=None), BARE_SSL_PROXY),
    ("GCP-NET-37", X.custom_ssl_policy("s", ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",)),
     X.custom_ssl_policy("s", ("TLS_RSA_WITH_AES_128_CBC_SHA",)), BARE_CUSTOM_SSL),
    ("GCP-NET-38", X.armor_policy("a", X.armor_rule(1000, expr=X.CVE_CANARY), X.DEFAULT_ALLOW),
     X.armor_policy("a", X.DEFAULT_ALLOW), BARE_ARMOR),
    ("GCP-NET-39", X.armor_policy("a", X.armor_rule(1000, expr=X.CVE_CANARY), X.DEFAULT_ALLOW),
     X.armor_policy("a", X.armor_rule(1000, expr=X.CVE_CANARY, preview=True), X.DEFAULT_ALLOW), BARE_ARMOR),
    ("GCP-NET-40", X.https_proxy("p", quic="ENABLE"), X.https_proxy("p", quic="DISABLE"), None),
    ("GCP-NET-41", X.zone("z"), X.zone("z", logging=False), BARE_ZONE),
    ("GCP-NET-42", X.peered_network("n"), X.peered_network("n", export=True), None),
    ("GCP-VM-13", X.vm("v"), X.vm("v", deletion_protection=False), BARE_VM),
    ("GCP-VM-14", X.vm("v"), X.vm("v", spot=True), BARE_VM),
    ("GCP-VM-15", X.vm("v", metadata={"enable-oslogin": "TRUE"}), X.vm("v", metadata={"enable-oslogin": "FALSE"}), BARE_VM),
    ("GCP-VM-16", X.vm("v"), X.vm("v", guest_attrs=True), None),
    ("GCP-VM-17", X.vm("v"), X.vm("v", nested=True), None),
    ("GCP-VM-18", X.vm("v"), X.vm("v", labels=()), BARE_VM),
    ("GCP-VM-19", X.vm("v"), X.vm("v", boot_auto_delete=True), BARE_VM),
    ("GCP-VM-21", X.vm("v", metadata={"startup-script": "#!/bin/bash\napt-get update -y\n"}),
     X.vm("v", metadata={"startup-script": X.LEAKY_SCRIPT}), BARE_VM),
    ("GCP-VM-22", X.vm("v"), X.vm("v", network="default"), BARE_VM),
    ("GCP-VM-24", X.compute_project(), X.compute_project(oslogin="FALSE", ssh_keys=X.SSH_KEY), BARE_PROJECT),
    ("GCP-VM-25", X.compute_project(), X.compute_project(twofa="FALSE"), BARE_PROJECT),
    ("GCP-VM-26", X.compute_project(), X.compute_project(osconfig=None), BARE_PROJECT),
    ("GCP-VM-27", X.template("t"), X.template("t", public_ip=True), BARE_TPL),
    ("GCP-VM-28", X.template("t"), X.template("t", shielded=False), BARE_TPL),
    ("GCP-VM-29", X.template("t"), X.template("t", can_ip_forward=True), BARE_TPL),
    ("GCP-VM-30", X.template("t"), X.template("t", metadata={"serial-port-enable": "1"}), BARE_TPL),
    ("GCP-VM-31", X.template("t", metadata={"enable-oslogin": "TRUE"}), X.template("t"), BARE_TPL),
    ("GCP-VM-32", X.template("t"), X.template("t", metadata={"startup-script": X.LEAKY_TOKEN}), BARE_TPL),
    ("GCP-VM-33", X.template("t"), X.template("t", network="default"), BARE_TPL),
    ("GCP-VM-34", X.image_iam("i", ("roles/compute.imageUser", "group:a@acme.com")),
     X.image_iam("i", ("roles/compute.imageUser", "allAuthenticatedUsers")), BARE_IMAGE_IAM),
    ("GCP-VM-35", X.image("i"), X.image("i", kms=None), BARE_IMAGE),
    ("GCP-VM-36", X.disk("d"), X.disk("d", policies=()), BARE_DISK),
    ("GCP-VM-37", X.disk("d"), X.disk("d", users=()), BARE_DISK),
    ("GCP-VM-38", X.snapshot("s", created=RECENT), X.snapshot("s", created=OLD), BARE_SNAP),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, good, bad, unstated):
    assert _verdict(cid, good) == "PASS", cid
    assert _verdict(cid, bad) == "FAIL", cid
    if unstated is not None:
        assert _verdict(cid, unstated) in ("WARN", "FAIL"), f"{cid}: silence must not pass"


def test_every_new_id_is_declared_contiguously_and_evaluated():
    for cid in NET_IDS + VM_IDS:
        assert cid in C.DEFS, cid
        assert cid in C.CHECKS or cid in C.PROJECT_CHECKS, cid
    assert set(NET_IDS) - set(C.CHECKS) == {"GCP-NET-32", "GCP-NET-43"}
    assert set(VM_IDS) - set(C.CHECKS) == {"GCP-VM-20", "GCP-VM-23"}
    for cid in CASES:
        assert cid[0] in NET_IDS + VM_IDS


# ── the firewall port tables ──────────────────────────────────────────────────
def test_every_family_port_is_in_the_sensitive_rollup_and_web_ports_are_not():
    for fam in NET.PORT_FAMILIES.values():
        assert set(fam) <= set(NET.SENSITIVE_PORTS)
    assert 80 not in NET.SENSITIVE_PORTS and 443 not in NET.SENSITIVE_PORTS
    assert 22 in NET.SENSITIVE_PORTS and 3389 in NET.SENSITIVE_PORTS


def test_a_rule_opening_everything_is_net_05s_finding_not_a_family_one():
    row = X.fw("f", sources=X.INTERNET, allowed=X.ALL)
    assert _verdict("GCP-NET-05", row) == "FAIL"
    for cid in ("GCP-NET-21", "GCP-NET-22", "GCP-NET-23", "GCP-NET-24", "GCP-NET-25", "GCP-NET-26", "GCP-NET-28"):
        assert _verdict(cid, row) == "PASS", cid


def test_a_disabled_or_internal_rule_never_fails_a_family_check():
    disabled = X.fw("f", sources=X.INTERNET, allowed=X.tcp("3306"), disabled=True)
    internal = X.fw("f", sources=("10.0.0.0/8",), allowed=X.tcp("3306"))
    deny = X.fw("f", sources=X.INTERNET, allowed=None, denied=X.tcp("3306"))
    for row in (disabled, internal, deny):
        assert _verdict("GCP-NET-21", row) == "PASS"
        assert _verdict("GCP-NET-18", row) == "PASS"


def test_an_egress_rule_without_destinations_reaches_every_destination():
    assert _verdict("GCP-NET-19", X.fw("f", direction="EGRESS", allowed=({"IPProtocol": "tcp"},))) == "FAIL"
    assert _verdict("GCP-NET-19", X.fw("f", direction="EGRESS", dests=("10.0.0.0/8",), allowed=X.ALL)) == "PASS"
    assert _verdict("GCP-NET-19", X.fw("f", direction="EGRESS", dests=X.INTERNET, allowed=None, denied=X.ALL)) == "PASS"
    assert _verdict("GCP-NET-19", X.fw("f", sources=X.INTERNET, allowed=X.ALL)) == "PASS", "ingress is not egress"


def test_the_flat_internal_check_ignores_narrow_or_port_limited_sources():
    assert _verdict("GCP-NET-29", X.fw("f", sources=("10.0.1.0/24",), allowed=X.ALL)) == "PASS"
    assert _verdict("GCP-NET-29", X.fw("f", sources=("10.0.0.0/8",), allowed=X.tcp("22"))) == "PASS"
    assert _verdict("GCP-NET-29", X.fw("f", sources=("172.16.0.0/12",), allowed=({"IPProtocol": "tcp"},))) == "FAIL"
    assert _verdict("GCP-NET-29", X.fw("f", sources=(), allowed=X.ALL)) == "PASS", "tag-sourced rule has no range"


def test_a_firewall_policy_judges_only_enabled_ingress_allows():
    pol = X.firewall_policy("p", X.policy_rule(1, src=X.INTERNET, disabled=True),
                            X.policy_rule(2, src=X.INTERNET, action="deny"),
                            X.policy_rule(3, src=X.INTERNET, direction="EGRESS"))
    assert _verdict("GCP-NET-30", pol) == "PASS"
    assert _verdict("GCP-NET-30", X.firewall_policy("p", rules_stated=False)) == "WARN"
    assert _verdict("GCP-NET-30", X.firewall_policy("p", X.policy_rule(1, src=("::/0",), l4=({"ipProtocol": "all"},)))) == "FAIL"


def test_a_router_without_nat_passes_and_an_unstated_nat_log_fails():
    assert _verdict("GCP-NET-31", X.router("r", nats=())) == "PASS"
    assert _verdict("GCP-NET-31", X.router("r", nat_logging=None)) == "FAIL"


# ── load balancer front ends ──────────────────────────────────────────────────
def test_an_external_forwarding_rule_publishing_every_port_or_a_range_fails():
    assert _verdict("GCP-NET-33", X.forwarding_rule("r", scheme="EXTERNAL", port_range=None, all_ports=True)) == "FAIL"
    assert _verdict("GCP-NET-33", X.forwarding_rule("r", scheme="EXTERNAL", port_range="1-1024")) == "FAIL"
    assert _verdict("GCP-NET-33", X.forwarding_rule("r", scheme="EXTERNAL", port_range=None, ports=("443", "8443"))) == "FAIL"
    assert _verdict("GCP-NET-33", X.forwarding_rule("r", scheme="INTERNAL", port_range="22-22")) == "PASS"
    assert _verdict("GCP-NET-33", X.forwarding_rule("r", scheme="EXTERNAL", port_range=None)) == "WARN"


def _rows(cid, estate, scope=F.SCOPE):
    snap = I.collect(F.FakeAssets(estate), scope, clock=lambda: F.COLLECTED_AT)
    return {(r.resource.rsplit("/", 1)[-1], r.status) for r in C.evaluate(snap).results if r.check_id == cid}


def test_a_plain_http_front_end_fails_unless_a_redirect_map_exists_then_it_is_unproven():
    http = X.forwarding_rule("web-http", target_kind="targetHttpProxies", target="h", port_range="80-80")
    https = X.forwarding_rule("web-https")
    internal = X.forwarding_rule("ilb", scheme="INTERNAL", target_kind="targetHttpProxies", port_range="80-80")
    estate = {"projects": [F.project()], "forwarding_rules": [http, https, internal], "url_maps": [X.url_map("web")]}
    assert _rows("GCP-NET-32", estate) == {("web-http", "FAIL"), ("web-https", "PASS"), ("ilb", "PASS")}
    estate["url_maps"].append(X.url_map("redirect", https_redirect=True))
    assert _rows("GCP-NET-32", estate) == {("web-http", "WARN"), ("web-https", "PASS"), ("ilb", "PASS")}, \
        "the proxy that links rule and map is not read, so a redirect in the project is not proof"


def test_iap_and_logging_apply_to_external_http_backends_only():
    assert _verdict("GCP-NET-35", X.backend("b", scheme="INTERNAL_MANAGED", iap=None)) == "PASS"
    assert _verdict("GCP-NET-35", X.backend("b", protocol="TCP", iap=None)) == "PASS"
    assert _verdict("GCP-NET-35", X.backend("b", iap=None)) == "FAIL"
    assert _verdict("GCP-NET-34", X.backend("b", protocol="TCP", logging=None)) == "PASS"
    assert _verdict("GCP-NET-34", X.backend("b", logging=None)) == "FAIL"


def test_cloud_armor_edge_policies_and_default_deny_postures():
    edge = X.armor_policy("e", X.DEFAULT_ALLOW, type_="CLOUD_ARMOR_EDGE")
    assert _verdict("GCP-NET-38", edge) == "PASS"
    assert _verdict("GCP-NET-39", edge) == "FAIL"
    allowlist = X.armor_policy("a", X.armor_rule(1000, action="allow", src=("203.0.113.0/24",)),
                               X.armor_rule(2147483647, action="deny(403)"))
    assert _verdict("GCP-NET-39", allowlist) == "PASS"
    canary_allow = X.armor_policy("a", X.armor_rule(1000, action="allow", expr=X.CVE_CANARY), X.DEFAULT_ALLOW)
    assert _verdict("GCP-NET-38", canary_allow) == "FAIL"
    throttled = X.armor_policy("a", X.armor_rule(1000, action="throttle"), X.DEFAULT_ALLOW)
    assert _verdict("GCP-NET-39", throttled) == "PASS"


def test_a_non_custom_ssl_policy_is_judged_by_net_14_not_by_the_cipher_check():
    assert _verdict("GCP-NET-37", F.ssl_policy("s", min_tls="TLS_1_0", profile="COMPATIBLE")) == "PASS"
    assert _verdict("GCP-NET-14", F.ssl_policy("s", min_tls="TLS_1_0", profile="COMPATIBLE")) == "FAIL"


def test_quic_platform_default_passes_and_private_zones_defer_to_the_dns_policy():
    assert _verdict("GCP-NET-40", F.https_proxy("p")) == "PASS"
    assert _verdict("GCP-NET-41", X.zone("z", visibility="private", logging=None)) == "PASS"


# ── VPC networks ──────────────────────────────────────────────────────────────
def test_the_egress_deny_project_check_needs_an_internet_wide_enabled_deny():
    estate = {"projects": [F.project()], "networks": [F.network("prod")], "firewalls": []}
    assert _rows("GCP-NET-43", estate) == {("prod", "FAIL")}
    estate["firewalls"] = [X.fw("deny-some", direction="EGRESS", dests=("10.0.0.0/8",), allowed=None, denied=X.ALL)]
    assert _rows("GCP-NET-43", estate) == {("prod", "FAIL")}, "a deny to one range is not an internet deny"
    estate["firewalls"] = [X.fw("deny-off", direction="EGRESS", dests=X.INTERNET, allowed=None, denied=X.ALL, disabled=True)]
    assert _rows("GCP-NET-43", estate) == {("prod", "FAIL")}
    estate["firewalls"] = [X.egress_deny("prod")]
    assert _rows("GCP-NET-43", estate) == {("prod", "PASS")}
    estate["firewalls"] = [X.fw("deny-all-dest", direction="EGRESS", allowed=None, denied=X.ALL, network="prod")]
    assert _rows("GCP-NET-43", estate) == {("prod", "PASS")}, "no destination range means every destination"


def test_a_peering_without_export_passes_even_with_many_peers():
    assert _verdict("GCP-NET-42", X.peered_network("n", peers=3)) == "PASS"
    assert _verdict("GCP-NET-42", X.peered_network("n", export=True, peers=3)) == "FAIL"


# ── compute ───────────────────────────────────────────────────────────────────
def test_gke_nodes_are_not_judged_for_lifecycle_settings_they_do_not_own():
    node = X.vm("gke-prod-pool-1", deletion_protection=False, spot=True, boot_auto_delete=True)
    for cid in ("GCP-VM-13", "GCP-VM-14", "GCP-VM-19"):
        assert _verdict(cid, node) == "PASS", cid
    assert _verdict("GCP-VM-22", X.vm("gke-prod-pool-1", network="default")) == "FAIL", \
        "the network it sits in is still a finding"


def test_secret_patterns_match_credentials_and_not_public_keys_or_placeholders():
    hit = lambda value: bool(VM._secret_in_items([{"key": "startup-script", "value": value}]))   # noqa: E731
    assert hit("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
    assert hit("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    assert hit("key=AIzaSyA-example-example-example-exampl0")
    assert hit('{"type": "service_account", "private_key_id": "abc"}')
    assert hit("mysql -u app --password=hunter2hunter2")
    assert not hit("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7example dev@acme.com")
    assert not hit("export DB_PASSWORD=${DB_PASSWORD}")
    assert not hit("token: $(gcloud secrets versions access latest --secret=api)")
    assert not hit("enable-oslogin=TRUE")
    assert not VM._secret_in_items([{"key": "ssh-keys", "value": "dev:ssh-rsa password=notreallyasecret"}]), \
        "the ssh-keys entry is public material by design"


def test_an_instance_os_login_override_is_read_only_when_explicit():
    assert _verdict("GCP-VM-15", X.vm("v")) == "PASS"
    assert _verdict("GCP-VM-15", X.vm("v", metadata={"enable-oslogin": "false"})) == "FAIL"
    rows = _project("GCP-VM-23", {"instances": [X.vm("v", metadata={"sshKeys": X.SSH_KEY})],
                                  "compute_projects": [X.compute_project(oslogin="FALSE")]})
    assert rows[0][1] == "FAIL", "the legacy key spelling counts"
    rows = _project("GCP-VM-23", {"instances": [X.vm("v", metadata={"ssh-keys": X.SSH_KEY, "enable-oslogin": "TRUE"})],
                                  "compute_projects": [X.compute_project(oslogin="FALSE")]})
    assert rows[0][1] == "PASS", "the instance's own OS Login overrides the project"


def test_project_two_factor_cannot_pass_while_os_login_is_off():
    assert _verdict("GCP-VM-25", X.compute_project(oslogin="FALSE", twofa="TRUE")) == "FAIL"
    assert _verdict("GCP-VM-25", X.compute_project(oslogin=None, twofa="TRUE")) == "FAIL"
    assert _verdict("GCP-VM-24", X.compute_project(oslogin="TRUE", ssh_keys=X.SSH_KEY)) == "PASS", \
        "metadata keys are ignored under OS Login"


def test_template_ssh_posture_mirrors_the_instance_check():
    assert _verdict("GCP-VM-31", X.template("t", metadata={"block-project-ssh-keys": "TRUE"})) == "PASS"
    assert _verdict("GCP-VM-31", X.template("t", metadata={"enable-oslogin": "FALSE", "block-project-ssh-keys": "TRUE"})) == "FAIL", \
        "an explicit OS Login override loses even with project keys blocked"
    assert _verdict("GCP-VM-27", X.template("t", shielded=None, can_ip_forward=None)) == "PASS"
    assert _verdict("GCP-VM-28", X.template("t", shielded=None)) == "FAIL"
    assert _verdict("GCP-VM-29", X.template("t", can_ip_forward=None)) == "WARN"


def test_deprecated_image_disks_are_judged_only_for_the_projects_own_images():
    public = X.disk("c")
    public["resource"]["data"]["sourceImage"] = f"{X.API}/projects/debian-cloud/global/images/debian-12-bookworm"
    estate = {"projects": [F.project()],
              "images": [X.image("old", deprecated="OBSOLETE"), X.image("new")],
              "disks": [X.disk("a", source_image="old"), X.disk("b", source_image="new"), X.disk("none"), public]}
    assert _rows("GCP-VM-20", estate) == {("a", "FAIL"), ("b", "PASS")}
    estate["images"] = []
    assert _rows("GCP-VM-20", estate) == set(), "an image outside the inventory yields no verdict"


def test_an_unattached_disk_is_judged_only_when_ready():
    assert _verdict("GCP-VM-37", X.disk("d", users=(), status="CREATING")) == "PASS"
    assert _verdict("GCP-VM-37", X.disk("d", users=(), status=None)) == "WARN"


def test_a_snapshot_age_without_a_collection_time_does_not_guess():
    assert _verdict("GCP-VM-38", X.snapshot("s", created=OLD), collected_at=0.0) == "WARN"
    assert _verdict("GCP-VM-38", X.snapshot("s", created=OLD)) == "FAIL"
    assert _verdict("GCP-VM-38", X.snapshot("s", created=RECENT)) == "PASS"


# ── the estates ───────────────────────────────────────────────────────────────
def test_the_exposed_estate_fails_and_passes_every_new_check():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    statuses = {}
    for r in C.evaluate(snap).results:
        statuses.setdefault(r.check_id, set()).add(r.status)
    never_fail = [c for c in NET_IDS + VM_IDS if "FAIL" not in statuses.get(c, set())]
    never_pass = [c for c in NET_IDS + VM_IDS if "PASS" not in statuses.get(c, set())]
    assert never_fail == [], never_fail
    assert never_pass == [], never_pass


def test_the_fixture_rows_this_module_adds_to_the_hardened_estate_all_pass():
    """The HARDENED dict's own rows pass every check of their family (a hardened fixture
    that fails is a mislabelled exposed one), apart from the WARNs a builder leaves
    unstated on purpose."""
    # a family may be a callable, dated when the estate is built (as _fake_gcp._merge reads it)
    estate = {"projects": [F.project()],
              **{fam: (rows() if callable(rows) else list(rows))
                 for fam, rows in X.HARDENED.items()}}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    bad = sorted({(r.check_id, r.resource.rsplit("/", 1)[-1], r.message.split(" | ")[0])
                  for r in C.evaluate(snap).results
                  if r.status == "FAIL" and r.section in (NET.SECTION, VM.SECTION)})
    assert bad == [], bad


def test_the_declarations_say_how_the_defect_is_exploited_and_how_to_fix_it():
    for cid in NET_IDS + VM_IDS:
        d = C.DEFS[cid]
        assert len(d.risk) >= 200 and d.impact and len(d.steps) >= 2, cid
        assert "gcloud " in d.remediation, cid
        assert d.section in ("GCP-NETWORK", "GCP-COMPUTE"), cid
