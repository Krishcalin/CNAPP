"""Fixture extension for the network and compute families (GCP-NET-18..43, GCP-VM-13..38):
one configured row (``HARDENED``) and one misconfigured row (``EXPOSED``) per check, in
Cloud Asset Inventory's shape. ``tests/_fake_gcp._extensions`` merges these into the
estates; nothing else needs to know this file exists.

The builders extend ``tests/_fake_gcp``'s rather than replacing them: a compute instance
is ``F.instance(...)`` with the fields the newer checks read (deletionProtection,
scheduling, labels, disks[].autoDelete, advancedMachineFeatures) patched on.
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timezone
from typing import Optional, Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402

PID = F.PROJECT_ID
CMEK = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
API = "https://www.googleapis.com/compute/v1"          # a resource URL prefix, as CAI writes it
TCP_443 = ({"IPProtocol": "tcp", "ports": ["443"]},)
ALL = ({"IPProtocol": "all"},)
INTERNET = ("0.0.0.0/0",)


def _data(a: dict) -> dict:
    return a["resource"]["data"]


# ── network builders ──────────────────────────────────────────────────────────
def fw(name: str, *, direction: str = "INGRESS", sources: Sequence[str] = ("10.0.0.0/8",),
       dests: Sequence[str] = (), allowed: Optional[Sequence[dict]] = TCP_443,
       denied: Optional[Sequence[dict]] = None, target_tags: Sequence[str] = (),
       target_sas: Sequence[str] = (), disabled: bool = False, logging: Optional[bool] = True,
       network: str = "prod", priority: int = 1000) -> dict:
    """A firewall rule with every field the rule checks read (``F.firewall`` has no
    targets, destinations or deny list)."""
    data = {"name": name, "direction": direction, "network": f"global/networks/{network}",
            "priority": priority, "disabled": disabled}
    if allowed is not None:
        data["allowed"] = list(allowed)
    if denied is not None:
        data["denied"] = list(denied)
    if direction == "INGRESS" and sources:
        data["sourceRanges"] = list(sources)
    if dests:
        data["destinationRanges"] = list(dests)
    if target_tags:
        data["targetTags"] = list(target_tags)
    if target_sas:
        data["targetServiceAccounts"] = list(target_sas)
    if logging is not None:
        data["logConfig"] = {"enable": logging}
    return F.asset("compute.googleapis.com/Firewall",
                   f"//compute.googleapis.com/projects/{PID}/global/firewalls/{name}", data,
                   location="global")


def tcp(*ports: str) -> Sequence[dict]:
    return ({"IPProtocol": "tcp", "ports": list(ports)},)


def policy_rule(priority: int, *, action: str = "allow", direction: str = "INGRESS",
                src: Sequence[str] = ("10.0.0.0/8",),
                l4: Sequence[dict] = ({"ipProtocol": "tcp", "ports": ["443"]},),
                disabled: bool = False, logging: bool = True) -> dict:
    return {"priority": priority, "action": action, "direction": direction, "disabled": disabled,
            "enableLogging": logging, "match": {"srcIpRanges": list(src), "layer4Configs": list(l4)}}


def firewall_policy(name: str, *rules: dict, associations: int = 1,
                    rules_stated: bool = True) -> dict:
    data = {"name": str(F._stable_hash(name) % 10**12), "shortName": name,
            "associations": [{"name": f"{name}-{i}", "attachmentTarget": f"projects/{PID}/global/networks/prod"}
                             for i in range(associations)]}
    if rules_stated:
        data["rules"] = list(rules)
    return F.asset("compute.googleapis.com/FirewallPolicy",
                   f"//compute.googleapis.com/projects/{PID}/global/firewallPolicies/{name}", data,
                   location="global")


def router(name: str, *, nats: Sequence[str] = ("nat-1",), nat_logging: Optional[bool] = True) -> dict:
    data = {"name": name, "network": "global/networks/prod", "region": "us-central1", "nats": []}
    for n in nats:
        nat = {"name": n, "natIpAllocateOption": "AUTO_ONLY",
               "sourceSubnetworkIpRangesToNat": "ALL_SUBNETWORKS_ALL_IP_RANGES"}
        if nat_logging is not None:
            nat["logConfig"] = {"enable": nat_logging, "filter": "ALL"}
        data["nats"].append(nat)
    return F.asset("compute.googleapis.com/Router",
                   f"//compute.googleapis.com/projects/{PID}/regions/us-central1/routers/{name}", data)


def forwarding_rule(name: str, *, scheme: Optional[str] = "EXTERNAL_MANAGED",
                    target_kind: str = "targetHttpsProxies", target: str = "web",
                    port_range: Optional[str] = "443-443", ports: Sequence[str] = (),
                    all_ports: bool = False, global_: bool = True) -> dict:
    data = {"name": name, "IPAddress": "34.1.2.3", "IPProtocol": "TCP",
            "target": f"{API}/projects/{PID}/global/{target_kind}/{target}"}
    if scheme:
        data["loadBalancingScheme"] = scheme
    if port_range:
        data["portRange"] = port_range
    if ports:
        data["ports"] = list(ports)
    if all_ports:
        data["allPorts"] = True
    if global_:
        return F.asset("compute.googleapis.com/GlobalForwardingRule",
                       f"//compute.googleapis.com/projects/{PID}/global/forwardingRules/{name}", data,
                       location="global")
    return F.asset("compute.googleapis.com/ForwardingRule",
                   f"//compute.googleapis.com/projects/{PID}/regions/us-central1/forwardingRules/{name}",
                   data)


def url_map(name: str, *, https_redirect: bool = False) -> dict:
    data = {"name": name}
    if https_redirect:
        data["defaultUrlRedirect"] = {"httpsRedirect": True, "redirectResponseCode": "MOVED_PERMANENTLY_DEFAULT",
                                      "stripQuery": False}
    else:
        data["defaultService"] = "global/backendServices/web-be"
    return F.asset("compute.googleapis.com/UrlMap",
                   f"//compute.googleapis.com/projects/{PID}/global/urlMaps/{name}", data, location="global")


def backend(name: str, *, scheme: Optional[str] = "EXTERNAL_MANAGED", protocol: Optional[str] = "HTTPS",
            armor: Optional[str] = "edge", logging: Optional[bool] = True,
            iap: Optional[bool] = True) -> dict:
    data = {"name": name}
    if scheme:
        data["loadBalancingScheme"] = scheme
    if protocol:
        data["protocol"] = protocol
    if armor:
        data["securityPolicy"] = f"global/securityPolicies/{armor}"
    if logging is not None:
        data["logConfig"] = {"enable": logging, "sampleRate": 1.0}
    if iap is not None:
        data["iap"] = {"enabled": iap, "oauth2ClientId": "client-id"}
    return F.asset("compute.googleapis.com/BackendService",
                   f"//compute.googleapis.com/projects/{PID}/global/backendServices/{name}", data,
                   location="global")


def ssl_proxy(name: str, *, policy: Optional[str] = "modern") -> dict:
    data = {"name": name, "service": "global/backendServices/tcp-be",
            "sslCertificates": ["global/sslCertificates/cert"], "proxyHeader": "NONE"}
    if policy:
        data["sslPolicy"] = f"{API}/projects/{PID}/global/sslPolicies/{policy}"
    return F.asset("compute.googleapis.com/TargetSslProxy",
                   f"//compute.googleapis.com/projects/{PID}/global/targetSslProxies/{name}", data,
                   location="global")


def custom_ssl_policy(name: str, features: Optional[Sequence[str]], *, min_tls: str = "TLS_1_2") -> dict:
    data = {"name": name, "minTlsVersion": min_tls, "profile": "CUSTOM"}
    if features is not None:
        data["customFeatures"] = list(features)
    return F.asset("compute.googleapis.com/SslPolicy",
                   f"//compute.googleapis.com/projects/{PID}/global/sslPolicies/{name}", data, location="global")


def armor_rule(priority: int, *, action: str = "deny(403)", expr: Optional[str] = None,
               src: Sequence[str] = ("*",), preview: bool = False) -> dict:
    rule = {"priority": priority, "action": action, "preview": preview}
    if expr:
        rule["match"] = {"expr": {"expression": expr}}
    else:
        rule["match"] = {"versionedExpr": "SRC_IPS_V1", "config": {"srcIpRanges": list(src)}}
    return rule


CVE_CANARY = "evaluatePreconfiguredWaf('cve-canary')"
DEFAULT_ALLOW = armor_rule(2147483647, action="allow")


def armor_policy(name: str, *rules: dict, type_: str = "CLOUD_ARMOR", adaptive: bool = True,
                 rules_stated: bool = True) -> dict:
    data = {"name": name, "type": type_,
            "adaptiveProtectionConfig": {"layer7DdosDefenseConfig": {"enable": adaptive}}}
    if rules_stated:
        data["rules"] = list(rules)
    return F.asset("compute.googleapis.com/SecurityPolicy",
                   f"//compute.googleapis.com/projects/{PID}/global/securityPolicies/{name}", data,
                   location="global")


def https_proxy(name: str, *, quic: Optional[str] = None, policy: Optional[str] = "modern") -> dict:
    a = F.https_proxy(name, policy=policy)
    if quic:
        _data(a)["quicOverride"] = quic
    return a


def zone(name: str, *, visibility: str = "public", logging: Optional[bool] = True) -> dict:
    a = F.dns_zone(name, visibility=visibility)
    if logging is not None:
        _data(a)["cloudLoggingConfig"] = {"enableLogging": logging}
    return a


def peered_network(name: str, *, export: bool = False, peers: int = 1) -> dict:
    a = F.network(name)
    _data(a)["peerings"] = [{"name": f"{name}-peer-{i}", "network": f"projects/partner-{i}/global/networks/shared",
                             "state": "ACTIVE", "exportCustomRoutes": export, "importCustomRoutes": False}
                            for i in range(peers)]
    return a


def egress_deny(network: str) -> dict:
    return fw(f"deny-egress-{network}", direction="EGRESS", dests=INTERNET, allowed=None, denied=ALL,
              network=network, priority=65000)


# ── compute builders ──────────────────────────────────────────────────────────
def vm(name: str, *, deletion_protection: Optional[bool] = True, spot: bool = False,
       labels: Sequence[str] = ("owner", "env"), boot_auto_delete: Optional[bool] = False,
       network: str = "prod", guest_attrs: bool = False, nested: bool = False,
       metadata: Optional[dict] = None, **kw) -> dict:
    a = F.instance(name, metadata=metadata, **kw)
    d = _data(a)
    if deletion_protection is not None:
        d["deletionProtection"] = deletion_protection
    d["scheduling"] = {"preemptible": spot, "provisioningModel": "SPOT" if spot else "STANDARD",
                       "onHostMaintenance": "TERMINATE" if spot else "MIGRATE", "automaticRestart": not spot}
    if labels:
        d["labels"] = {k: "x" for k in labels}
    boot = {"deviceName": "boot", "boot": True, "source": f"zones/us-central1-a/disks/{name}"}
    if boot_auto_delete is not None:
        boot["autoDelete"] = boot_auto_delete
    d["disks"] = [boot]
    for nic in d["networkInterfaces"]:
        nic["network"] = f"global/networks/{network}"
    if nested:
        d["advancedMachineFeatures"] = {"enableNestedVirtualization": True}
    if guest_attrs:
        d["metadata"]["items"].append({"key": "enable-guest-attributes", "value": "TRUE"})
    return a


def template(name: str, *, public_ip: bool = False, shielded: Optional[bool] = True,
             can_ip_forward: Optional[bool] = False, metadata: Optional[dict] = None,
             network: str = "prod", **kw) -> dict:
    a = F.instance_template(name, **kw)
    p = _data(a)["properties"]
    nic = {"network": f"global/networks/{network}", "subnetwork": f"regions/us-central1/subnetworks/{network}"}
    if public_ip:
        nic["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT", "name": "external-nat"}]
    p["networkInterfaces"] = [nic]
    if shielded is not None:
        p["shieldedInstanceConfig"] = {"enableSecureBoot": shielded, "enableVtpm": shielded,
                                       "enableIntegrityMonitoring": shielded}
    if can_ip_forward is not None:
        p["canIpForward"] = can_ip_forward
    p["metadata"] = {"items": [{"key": k, "value": v} for k, v in (metadata or {}).items()]}
    return a


def compute_project(*, oslogin: Optional[str] = "TRUE", twofa: Optional[str] = "TRUE",
                    osconfig: Optional[str] = "TRUE", ssh_keys: Optional[str] = None,
                    number: str = F.PROJECT, project_id: str = PID) -> dict:
    a = F.compute_project(oslogin, number=number, project_id=project_id)
    items = _data(a)["commonInstanceMetadata"]["items"]
    for key, value in (("enable-oslogin-2fa", twofa), ("enable-osconfig", osconfig), ("ssh-keys", ssh_keys)):
        if value is not None:
            items.append({"key": key, "value": value})
    return a


def image(name: str, *, kms: Optional[str] = CMEK, deprecated: Optional[str] = None) -> dict:
    data = {"name": name, "status": "READY", "family": "app", "sourceDisk": "zones/us-central1-a/disks/build"}
    if kms:
        data["imageEncryptionKey"] = {"kmsKeyName": kms}
    if deprecated:
        data["deprecated"] = {"state": deprecated, "replacement": f"{API}/projects/{PID}/global/images/app-2026-01"}
    return F.asset("compute.googleapis.com/Image", f"//compute.googleapis.com/projects/{PID}/global/images/{name}",
                   data, location="global")


def image_iam(name: str, *bindings) -> dict:
    return F.asset("compute.googleapis.com/Image", f"//compute.googleapis.com/projects/{PID}/global/images/{name}",
                   iam=F.iam_policy(*bindings))


def disk(name: str, *, kms: Optional[str] = CMEK, source_image: Optional[str] = None,
         policies: Sequence[str] = ("daily",), users: Sequence[str] = ("api-1",),
         status: Optional[str] = "READY") -> dict:
    a = F.disk(name, kms=kms)
    d = _data(a)
    if status:
        d["status"] = status
    if source_image:
        d["sourceImage"] = f"{API}/projects/{PID}/global/images/{source_image}"
    if policies:
        d["resourcePolicies"] = [f"regions/us-central1/resourcePolicies/{p}" for p in policies]
    if users:
        d["users"] = [f"zones/us-central1-a/instances/{u}" for u in users]
    return a


def _days_ago(days: int) -> str:
    """RFC 3339, relative to the wall clock: the plugin stamps ``collected_at`` from
    ``time.time()``, so a PASS row for an age check must be young against today as well
    as against ``F.COLLECTED_AT``."""
    t = datetime.fromtimestamp(time.time() - days * 86400, tz=timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def snapshot(name: str, *, created: Optional[str] = None, kms: Optional[str] = CMEK) -> dict:
    a = F.snapshot(name, kms=kms)
    if created:
        _data(a)["creationTimestamp"] = created
    return a


SSH_KEY = "dev:ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7examplekeymaterial dev@acme.com"
LEAKY_SCRIPT = "#!/bin/bash\nexport DB_PASSWORD=Sup3rS3cretPassw0rd\n/opt/app/start\n"
LEAKY_TOKEN = "curl -H 'Authorization: Bearer ya29.a0AfH6SMBexampleexampleexampleexample' https://example.invalid/"


HARDENED = {
    "firewalls": [
        fw("allow-https-web", sources=INTERNET, allowed=TCP_443, target_tags=("web",)),
        egress_deny("prod"), egress_deny("peered-ok"),
    ],
    "firewall_policies": [firewall_policy("net-baseline", policy_rule(1000))],
    "routers": [router("nat-router")],
    "forwarding_rules": [forwarding_rule("web-https")],
    "url_maps": [url_map("web")],
    "backend_services": [backend("api-be"), backend("tcp-be", protocol="TCP", logging=None, iap=None)],
    "target_ssl_proxies": [ssl_proxy("tcp-ssl")],
    "ssl_policies": [custom_ssl_policy("custom-strong", ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",))],
    "security_policies": [armor_policy("waf", armor_rule(1000, expr=CVE_CANARY), DEFAULT_ALLOW)],
    "target_https_proxies": [https_proxy("web-h3", quic="ENABLE")],
    "dns_zones": [zone("acme-logged")],
    "networks": [peered_network("peered-ok")],
    "dns_policies": [F.dns_policy("logging-peered", networks=("peered-ok",))],
    "instances": [vm("api-1", metadata={"block-project-ssh-keys": "TRUE", "enable-oslogin": "TRUE"},
                     confidential=True)],
    "instance_templates": [template("api-tpl", metadata={"enable-oslogin": "TRUE"})],
    "compute_projects": [compute_project()],
    "images": [image("app-2026-01")],
    "image_iam": [image_iam("app-2026-01", ("roles/compute.imageUser", "group:deployers@acme.com"))],
    "disks": [disk("api-1-boot", source_image="app-2026-01")],
    # dated when the estate is built, not when this module is imported: the golden
    # (tests/test_cloud_golden_parity) freezes the wall clock while it builds the estate
    "snapshots": lambda: [snapshot("api-1-snap", created=_days_ago(10))],
}

EXPOSED = {
    "firewalls": [
        fw("open-egress", direction="EGRESS", dests=INTERNET, allowed=ALL),
        fw("default-allow-ssh", sources=INTERNET, allowed=tcp("22"), network="default"),
        fw("open-db", sources=INTERNET, allowed=tcp("3306", "5432")),
        fw("open-admin", sources=INTERNET, allowed=tcp("23", "5900")),
        fw("open-k8s", sources=INTERNET, allowed=tcp("6443", "10250")),
        fw("open-docker", sources=INTERNET, allowed=tcp("2375")),
        fw("open-mail", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["25"]},
                                                   {"IPProtocol": "udp", "ports": ["53"]})),
        fw("open-smb", sources=INTERNET, allowed=tcp("445", "389")),
        fw("open-http", sources=INTERNET, allowed=tcp("80")),
        fw("open-console", sources=INTERNET, allowed=tcp("8080", "8888")),
        fw("flat-internal", sources=("10.0.0.0/8",), allowed=ALL),
    ],
    "firewall_policies": [firewall_policy("open-policy", policy_rule(
        500, src=INTERNET, l4=({"ipProtocol": "tcp", "ports": ["22"]},)))],
    "routers": [router("nat-nolog", nat_logging=False)],
    "forwarding_rules": [
        forwarding_rule("web-http", target_kind="targetHttpProxies", target="web-http", port_range="80-80"),
        forwarding_rule("rdp-nlb", scheme="EXTERNAL", target_kind="targetPools", target="win",
                        port_range="3389-3389", global_=False),
    ],
    "target_ssl_proxies": [ssl_proxy("legacy-ssl", policy=None)],
    "ssl_policies": [custom_ssl_policy("custom-weak", ("TLS_RSA_WITH_3DES_EDE_CBC_SHA",))],
    "security_policies": [armor_policy("noop", DEFAULT_ALLOW),
                          armor_policy("preview-waf", armor_rule(1000, expr=CVE_CANARY, preview=True),
                                       DEFAULT_ALLOW)],
    "target_https_proxies": [https_proxy("web-noquic", quic="DISABLE")],
    "dns_zones": [zone("quiet", logging=False)],
    "networks": [peered_network("partner-export", export=True)],
    "instances": [vm("rogue-1", deletion_protection=False, spot=True, labels=(), boot_auto_delete=True,
                     network="default", guest_attrs=True, nested=True,
                     metadata={"enable-oslogin": "FALSE", "ssh-keys": SSH_KEY, "startup-script": LEAKY_SCRIPT})],
    "instance_templates": [template("rogue-tpl", public_ip=True, shielded=False, can_ip_forward=True,
                                    network="default",
                                    metadata={"serial-port-enable": "TRUE", "enable-oslogin": "FALSE",
                                              "startup-script": LEAKY_TOKEN})],
    "compute_projects": [compute_project(oslogin="FALSE", twofa=None, osconfig=None, ssh_keys=SSH_KEY,
                                         number=F.DEV, project_id=F.DEV_ID)],
    "images": [image("app-2024-01", kms=None, deprecated="DEPRECATED")],
    "image_iam": [image_iam("app-2024-01", ("roles/compute.imageUser", "allUsers"))],
    "disks": [disk("rogue-boot", kms=None, source_image="app-2024-01", policies=(), users=())],
    "snapshots": [snapshot("ancient-snap", created="2024-01-01T00:00:00Z")],
}
