"""A fake Cloud Asset Inventory for the GCP provider's tests: deterministic, offline, and
able to deny, throttle, truncate and page like the real one.

Estates are dicts of family name -> list of CAI assets, in Cloud Asset Inventory's own JSON
shape (``name``, ``assetType``, ``resource.data`` / ``iamPolicy`` / ``orgPolicy``,
``ancestors``, ``updateTime``), built with the helpers below so a test reads like the
resource it describes.
"""
from __future__ import annotations

import sys
import os
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.cnapp_collect import Page, ReadDenied, ReadThrottled               # noqa: E402
from engine.gcp_inventory import FAMILIES, PROJECT_TYPE                        # noqa: E402


def _stable_hash(value) -> int:
    """A hash that is the same in every process (Python's hash() is salted per
    process), so a fake id, and every golden built on it, is reproducible."""
    import hashlib
    return int(hashlib.sha256(str(value).encode()).hexdigest()[:15], 16)

ORG = "123456789012"
PROJECT = "987654321098"          # project number
PROJECT_ID = "acme-prod"
SCOPE = f"gcp.project.{PROJECT}"
ORG_SCOPE = f"gcp.org.{ORG}"
ANCESTORS = [f"projects/{PROJECT}", f"organizations/{ORG}"]
COLLECTED_AT = 1_767_225_600.0    # 2026-01-01T00:00:00Z

_BY_TYPES: Dict[tuple, str] = {(f.content_type, f.asset_types): f.name for f in FAMILIES.values()}


class FakeAssets:
    """``gcp_inventory.AssetSource`` over a scripted estate."""

    def __init__(self, estate: Optional[Dict[str, List[dict]]] = None, *,
                 projects: Iterable[dict] = (), deny: Iterable[str] = (),
                 deny_all: bool = False, throttle: Iterable[str] = (),
                 truncate: Iterable[str] = (), page_size: int = 0):
        self.estate = {k: list(v) for k, v in (estate or {}).items()}
        if "projects" not in self.estate:
            self.estate["projects"] = list(projects) or [project()]
        self.deny, self.deny_all = set(deny), deny_all
        self.throttle, self.truncate = set(throttle), set(truncate)
        self.page_size = page_size
        self.calls: List[str] = []
        self.split = 0

    def list_assets(self, parent: str, content_type: str, asset_types: Sequence[str],
                    page_token: Optional[str] = None) -> Page:
        name = _BY_TYPES.get((content_type, tuple(asset_types)))
        if name is None:
            raise AssertionError(f"the fake does not know this listing: {content_type} {asset_types}")
        self.calls.append(f"{name}:{content_type}")
        if self.deny_all or name in self.deny:
            raise ReadDenied(FAMILIES[name].action, "scripted")
        if name in self.throttle:
            raise ReadThrottled("scripted")
        rows = self.estate.get(name, [])
        if name in self.truncate:
            return Page(rows=rows[:1], truncated=True)
        if not self.page_size or len(rows) <= self.page_size:
            return Page(rows=list(rows))
        start = int(page_token or 0)
        end = start + self.page_size
        if start == 0:
            self.split += 1
        return Page(rows=rows[start:end], next_token=str(end) if end < len(rows) else None)


# ── asset builders ───────────────────────────────────────────────────────────
def asset(asset_type: str, name: str, data: Optional[dict] = None, *, iam: Optional[dict] = None,
          org_policy: Optional[list] = None, os_inventory: Optional[dict] = None,
          project: str = PROJECT, location: str = "us-central1",
          ancestors: Optional[list] = None, update_time: str = "2025-12-31T00:00:00Z") -> dict:
    a = {"name": name, "assetType": asset_type, "updateTime": update_time,
         "ancestors": ancestors if ancestors is not None else
         ([f"projects/{project}", f"organizations/{ORG}"] if project else [f"organizations/{ORG}"])}
    if iam is not None:
        a["iamPolicy"] = iam
    elif org_policy is not None:
        a["orgPolicy"] = org_policy
    elif os_inventory is not None:
        a["osInventory"] = os_inventory
    else:
        a["resource"] = {"data": data or {}, "location": location,
                         "parent": f"//cloudresourcemanager.googleapis.com/projects/{project}"
                         if project else f"//cloudresourcemanager.googleapis.com/organizations/{ORG}"}
    return a


def project(number: str = PROJECT, project_id: str = PROJECT_ID, **data) -> dict:
    return asset(PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{number}",
                 {"projectNumber": number, "projectId": project_id, "name": project_id,
                  "lifecycleState": "ACTIVE", **data}, project=number, location="global")


def iam_policy(*bindings, audit: Optional[list] = None) -> dict:
    """``iam_policy(("roles/owner", "user:a@acme.com", "serviceAccount:x@p.iam..."), ...)``"""
    pol = {"etag": "x", "bindings": [{"role": role, "members": list(members)}
                                     for role, *members in bindings]}
    if audit is not None:
        pol["auditConfigs"] = audit
    return pol


def project_iam(*bindings, number: str = PROJECT, audit: Optional[list] = None) -> dict:
    return asset(PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{number}",
                 iam=iam_policy(*bindings, audit=audit), project=number)


def org_iam(*bindings) -> dict:
    return asset("cloudresourcemanager.googleapis.com/Organization",
                 f"//cloudresourcemanager.googleapis.com/organizations/{ORG}",
                 iam=iam_policy(*bindings), project="")


def full_audit() -> list:
    return [{"service": "allServices", "auditLogConfigs": [
        {"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]


def service_account(email: str, *, disabled: bool = False, unique_id: str = "") -> dict:
    sid = email.split("@")[0]
    return asset("iam.googleapis.com/ServiceAccount",
                 f"//iam.googleapis.com/projects/{PROJECT_ID}/serviceAccounts/{email}",
                 {"email": email, "uniqueId": unique_id or f"1{_stable_hash(sid) % 10**15}", "disabled": disabled,
                  "projectId": PROJECT_ID}, location="global")


def service_account_iam(email: str, *bindings, unique_id: str = "") -> dict:
    """An account's IAM policy. ``unique_id`` names the record by the account's unique id,
    the other name form Cloud Asset Inventory documents for the asset (review finding R-11)."""
    return asset("iam.googleapis.com/ServiceAccount",
                 f"//iam.googleapis.com/projects/{PROJECT_ID}/serviceAccounts/{unique_id or email}",
                 iam=iam_policy(*bindings))


def sa_key(email: str, key_id: str, *, user_managed: bool = True,
           valid_after: str = "2025-12-01T00:00:00Z", disabled: bool = False, unique_id: str = "") -> dict:
    """A key. ``unique_id`` names the account by its unique id, the form Cloud Asset
    Inventory actually uses for a ServiceAccountKey asset (review finding R-11): the key
    then joins its account only through the account listing's ``uniqueId``."""
    acct = unique_id or email
    return asset("iam.googleapis.com/ServiceAccountKey",
                 f"//iam.googleapis.com/projects/{PROJECT_ID}/serviceAccounts/{acct}/keys/{key_id}",
                 {"name": f"projects/{PROJECT_ID}/serviceAccounts/{acct}/keys/{key_id}",
                  "keyType": "USER_MANAGED" if user_managed else "SYSTEM_MANAGED",
                  "validAfterTime": valid_after, "validBeforeTime": "9999-12-31T23:59:59Z",
                  "keyAlgorithm": "KEY_ALG_RSA_2048", "disabled": disabled}, location="global")


def custom_role(role_id: str, *permissions, deleted: bool = False) -> dict:
    return asset("iam.googleapis.com/Role", f"//iam.googleapis.com/projects/{PROJECT_ID}/roles/{role_id}",
                 {"name": f"projects/{PROJECT_ID}/roles/{role_id}", "includedPermissions": list(permissions),
                  "stage": "GA", "deleted": deleted}, location="global")


def api_key(key_id: str, *, restrictions: Optional[dict] = None, create_time: str = "2025-12-01T00:00:00Z",
            deleted: bool = False) -> dict:
    data = {"name": f"projects/{PROJECT}/locations/global/keys/{key_id}", "uid": key_id,
            "createTime": create_time, "displayName": key_id}
    if restrictions is not None:
        data["restrictions"] = restrictions
    if deleted:
        data["deleteTime"] = "2025-12-02T00:00:00Z"
    return asset("apikeys.googleapis.com/Key",
                 f"//apikeys.googleapis.com/projects/{PROJECT}/locations/global/keys/{key_id}",
                 data, location="global")


def essential_contact(email: str, *categories) -> dict:
    return asset("essentialcontacts.googleapis.com/Contact",
                 f"//essentialcontacts.googleapis.com/projects/{PROJECT}/contacts/{_stable_hash(email) % 10**6}",
                 {"email": email, "notificationCategorySubscriptions": list(categories) or ["ALL"],
                  "languageTag": "en"}, location="global")


def enabled_service(service: str, state: str = "ENABLED") -> dict:
    return asset("serviceusage.googleapis.com/Service",
                 f"//serviceusage.googleapis.com/projects/{PROJECT}/services/{service}",
                 {"name": f"projects/{PROJECT}/services/{service}", "state": state,
                  "config": {"name": service}}, location="global")


def bucket(name: str, *, ubla: Optional[bool] = True, pap: Optional[str] = "enforced",
           versioning: Optional[bool] = True, log_bucket: Optional[str] = "acme-logs",
           kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k",
           retention_locked: Optional[bool] = True, lifecycle: bool = True,
           soft_delete_seconds: Optional[int] = 604800, labels: Optional[dict] = None,
           acl_public: bool = False, website: bool = False) -> dict:
    data = {"name": name, "location": "US", "storageClass": "STANDARD", "iamConfiguration": {},
            "labels": {"owner": "platform", "data": "internal"} if labels is None else labels}
    if lifecycle:
        data["lifecycle"] = {"rule": [{"action": {"type": "Delete"},
                                       "condition": {"numNewerVersions": 3}}]}
    if soft_delete_seconds is not None:
        data["softDeletePolicy"] = {"retentionDurationSeconds": str(soft_delete_seconds)}
    if acl_public:
        data["acl"] = [{"entity": "allUsers", "role": "READER"}]
        data["defaultObjectAcl"] = [{"entity": "allUsers", "role": "READER"}]
    elif ubla is False:
        data["acl"] = [{"entity": "project-owners-1", "role": "OWNER"}]
        data["defaultObjectAcl"] = []
    if website:
        data["website"] = {"mainPageSuffix": "index.html", "notFoundPage": "404.html"}
    if ubla is not None:
        data["iamConfiguration"]["uniformBucketLevelAccess"] = {"enabled": ubla}
    if pap is not None:
        data["iamConfiguration"]["publicAccessPrevention"] = pap
    if versioning is not None:
        data["versioning"] = {"enabled": versioning}
    if log_bucket:
        data["logging"] = {"logBucket": log_bucket, "logObjectPrefix": name}
    if kms:
        data["encryption"] = {"defaultKmsKeyName": kms}
    if retention_locked is not None:
        data["retentionPolicy"] = {"retentionPeriod": "31536000", "isLocked": retention_locked}
    return asset("storage.googleapis.com/Bucket", f"//storage.googleapis.com/{name}", data, location="us")


def bucket_iam(name: str, *bindings) -> dict:
    return asset("storage.googleapis.com/Bucket", f"//storage.googleapis.com/{name}", iam=iam_policy(*bindings))


def instance(name: str, *, zone: str = "us-central1-a", sa: Optional[str] = "app-sa@acme-prod.iam.gserviceaccount.com",
             scopes: Sequence[str] = ("https://www.googleapis.com/auth/logging.write",),
             public_ip: bool = False, metadata: Optional[dict] = None, can_ip_forward: bool = False,
             shielded: bool = True, confidential: bool = False) -> dict:
    nic = {"network": "global/networks/prod", "subnetwork": "regions/us-central1/subnetworks/prod",
           "networkIP": "10.0.0.5"}
    if public_ip:
        nic["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT", "name": "external-nat", "natIP": "34.1.2.3"}]
    data = {"name": name, "zone": f"projects/{PROJECT_ID}/zones/{zone}", "status": "RUNNING",
            "networkInterfaces": [nic], "canIpForward": can_ip_forward,
            "metadata": {"items": [{"key": k, "value": v} for k, v in (metadata or {}).items()]},
            "serviceAccounts": [{"email": sa, "scopes": list(scopes)}] if sa else [],
            "shieldedInstanceConfig": {"enableSecureBoot": shielded, "enableVtpm": shielded,
                                       "enableIntegrityMonitoring": shielded},
            "confidentialInstanceConfig": {"enableConfidentialCompute": confidential},
            "disks": [{"deviceName": "boot", "boot": True}]}
    return asset("compute.googleapis.com/Instance",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/zones/{zone}/instances/{name}",
                 data, location=zone)


def compute_project(oslogin: Optional[str] = "TRUE", *, number: str = PROJECT,
                    project_id: str = PROJECT_ID) -> dict:
    items = [{"key": "enable-oslogin", "value": oslogin}] if oslogin is not None else []
    return asset("compute.googleapis.com/Project", f"//compute.googleapis.com/projects/{project_id}",
                 {"name": project_id, "commonInstanceMetadata": {"items": items},
                  "defaultServiceAccount": f"{number}-compute@developer.gserviceaccount.com"},
                 project=number, location="global")


def firewall(name: str, *, direction: str = "INGRESS", sources: Sequence[str] = ("10.0.0.0/8",),
             allowed: Sequence[dict] = ({"IPProtocol": "tcp", "ports": ["443"]},),
             disabled: bool = False, logging: Optional[bool] = True, network: str = "prod") -> dict:
    data = {"name": name, "direction": direction, "network": f"global/networks/{network}",
            "priority": 1000, "disabled": disabled, "allowed": list(allowed)}
    if direction == "INGRESS":
        data["sourceRanges"] = list(sources)
    if logging is not None:
        data["logConfig"] = {"enable": logging}
    return asset("compute.googleapis.com/Firewall",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/firewalls/{name}",
                 data, location="global")


def network(name: str, *, auto: bool = False, legacy: bool = False) -> dict:
    data = {"name": name, "autoCreateSubnetworks": auto, "routingConfig": {"routingMode": "REGIONAL"}}
    if legacy:
        data["IPv4Range"] = "10.240.0.0/16"
        del data["autoCreateSubnetworks"]
    return asset("compute.googleapis.com/Network",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/networks/{name}",
                 data, location="global")


def subnetwork(name: str, *, flow_logs: Optional[bool] = True, pga: Optional[bool] = True,
               region: str = "us-central1", purpose: str = "PRIVATE") -> dict:
    data = {"name": name, "region": region, "ipCidrRange": "10.0.0.0/24", "purpose": purpose,
            "network": "global/networks/prod"}
    if flow_logs is not None:
        data["logConfig"] = {"enable": flow_logs}
    if pga is not None:
        data["privateIpGoogleAccess"] = pga
    return asset("compute.googleapis.com/Subnetwork",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/regions/{region}/subnetworks/{name}",
                 data, location=region)


def dns_zone(name: str, *, visibility: str = "public", dnssec: Optional[str] = "on",
             algorithms: Sequence[str] = ("rsasha256", "rsasha256")) -> dict:
    data = {"name": name, "dnsName": f"{name}.example.com.", "visibility": visibility}
    if dnssec is not None:
        data["dnssecConfig"] = {"state": dnssec, "defaultKeySpecs": [
            {"keyType": "keySigning", "algorithm": algorithms[0], "keyLength": 2048},
            {"keyType": "zoneSigning", "algorithm": algorithms[1], "keyLength": 1024}]}
    return asset("dns.googleapis.com/ManagedZone", f"//dns.googleapis.com/projects/{PROJECT_ID}/managedZones/{name}",
                 data, location="global")


def rrset(zone: str, name: str, rtype: str, rrdatas: Sequence[str]) -> dict:
    """A Cloud DNS record set as Cloud Asset Inventory names it: under the zone's number
    (the fixture zones use their name as their number)."""
    return asset("dns.googleapis.com/ResourceRecordSet",
                 f"//dns.googleapis.com/projects/{PROJECT}/locations/global/managedZones/{zone}"
                 f"/rrsets/{name}./{rtype}",
                 {"kind": "dns#resourceRecordSet", "name": f"{name}.", "type": rtype,
                  "ttl": 300, "rrdatas": list(rrdatas)}, location="global")


def dns_policy(name: str, *, logging: bool = True, networks: Sequence[str] = ("prod",)) -> dict:
    return asset("dns.googleapis.com/Policy", f"//dns.googleapis.com/projects/{PROJECT_ID}/policies/{name}",
                 {"name": name, "enableLogging": logging,
                  "networks": [{"networkUrl": f"https://www.googleapis.com/compute/v1/projects/{PROJECT_ID}/global/networks/{n}"}
                               for n in networks]}, location="global")


def sql_instance(name: str, *, version: str = "POSTGRES_15", public_ip: bool = False,
                 authorized: Sequence[str] = (), ssl_mode: Optional[str] = "ENCRYPTED_ONLY",
                 backups: bool = True, pitr: bool = True, deletion_protection: bool = True,
                 kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k",
                 flags: Optional[dict] = None, password_policy: bool = True,
                 availability: str = "REGIONAL") -> dict:
    ipcfg = {"ipv4Enabled": public_ip, "authorizedNetworks": [{"value": a} for a in authorized],
             "privateNetwork": "projects/p/global/networks/prod"}
    if ssl_mode is not None:
        ipcfg["sslMode"] = ssl_mode
        ipcfg["requireSsl"] = ssl_mode != "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    backup = {"enabled": backups}
    if version.startswith("MYSQL"):
        backup["binaryLogEnabled"] = pitr
    else:
        backup["pointInTimeRecoveryEnabled"] = pitr
    data = {"name": name, "databaseVersion": version, "state": "RUNNABLE", "region": "us-central1",
            "settings": {"ipConfiguration": ipcfg, "backupConfiguration": backup,
                         "deletionProtectionEnabled": deletion_protection, "availabilityType": availability,
                         "databaseFlags": [{"name": k, "value": v} for k, v in (flags or {}).items()],
                         "passwordValidationPolicy": {"enablePasswordPolicy": password_policy}}}
    if kms:
        data["diskEncryptionConfiguration"] = {"kmsKeyName": kms}
    return asset("sqladmin.googleapis.com/Instance", f"//cloudsql.googleapis.com/projects/{PROJECT_ID}/instances/{name}",
                 data)


def bq_dataset(name: str, *, access: Sequence[dict] = ({"role": "OWNER", "userByEmail": "owner@acme.com"},),
               kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"datasetReference": {"datasetId": name, "projectId": PROJECT_ID}, "access": list(access),
            "location": "US"}
    if kms:
        data["defaultEncryptionConfiguration"] = {"kmsKeyName": kms}
    return asset("bigquery.googleapis.com/Dataset", f"//bigquery.googleapis.com/projects/{PROJECT_ID}/datasets/{name}",
                 data, location="us")


def kms_key(name: str, *, rotation: Optional[str] = "7776000s", purpose: str = "ENCRYPT_DECRYPT") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/locations/us/keyRings/ring/cryptoKeys/{name}", "purpose": purpose,
            "primary": {"state": "ENABLED"}}
    if rotation:
        data["rotationPeriod"] = rotation
        data["nextRotationTime"] = "2026-03-01T00:00:00Z"
    return asset("cloudkms.googleapis.com/CryptoKey",
                 f"//cloudkms.googleapis.com/projects/{PROJECT_ID}/locations/us/keyRings/ring/cryptoKeys/{name}",
                 data, location="us")


def kms_key_iam(name: str, *bindings) -> dict:
    return asset("cloudkms.googleapis.com/CryptoKey",
                 f"//cloudkms.googleapis.com/projects/{PROJECT_ID}/locations/us/keyRings/ring/cryptoKeys/{name}",
                 iam=iam_policy(*bindings))


def gke_cluster(name: str, *, private_nodes: bool = True, private_endpoint: bool = False,
                authorized: Sequence[str] = ("10.0.0.0/8",), abac: bool = False, client_cert: bool = False,
                workload_pool: Optional[str] = f"{PROJECT_ID}.svc.id.goog", shielded: bool = True,
                dataplane_v2: bool = True, binauthz: bool = True, channel: Optional[str] = "REGULAR",
                node_sa: str = "gke-nodes@acme-prod.iam.gserviceaccount.com", auto_upgrade: bool = True,
                image: str = "COS_CONTAINERD", metadata_mode: str = "GKE_METADATA",
                secrets_encrypted: bool = True, dashboard: bool = False, groups: bool = True,
                intranode: bool = True, autopilot: bool = False, logging: bool = True) -> dict:
    data = {"name": name, "location": "us-central1", "currentMasterVersion": "1.31.1-gke.1",
            "privateClusterConfig": {"enablePrivateNodes": private_nodes, "enablePrivateEndpoint": private_endpoint},
            "masterAuthorizedNetworksConfig": {"enabled": bool(authorized),
                                               "cidrBlocks": [{"cidrBlock": c} for c in authorized]},
            "legacyAbac": {"enabled": abac},
            "masterAuth": {"clientCertificateConfig": {"issueClientCertificate": client_cert}},
            "shieldedNodes": {"enabled": shielded},
            "networkConfig": {"datapathProvider": "ADVANCED_DATAPATH" if dataplane_v2 else "LEGACY_DATAPATH",
                              "enableIntraNodeVisibility": intranode},
            "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE" if binauthz else "DISABLED"},
            "loggingConfig": {"componentConfig": {"enableComponents":
                                                  ["SYSTEM_COMPONENTS", "WORKLOADS"] if logging else []}},
            "monitoringConfig": {"componentConfig": {"enableComponents":
                                                     ["SYSTEM_COMPONENTS"] if logging else []}},
            "databaseEncryption": {"state": "ENCRYPTED" if secrets_encrypted else "DECRYPTED"},
            "addonsConfig": {"kubernetesDashboard": {"disabled": not dashboard}},
            "authenticatorGroupsConfig": {"enabled": groups},
            "autopilot": {"enabled": autopilot},
            "nodePools": [{"name": "default-pool",
                           "config": {"serviceAccount": node_sa, "imageType": image,
                                      "oauthScopes": ["https://www.googleapis.com/auth/cloud-platform"],
                                      "shieldedInstanceConfig": {"enableSecureBoot": shielded,
                                                                 "enableIntegrityMonitoring": shielded},
                                      "workloadMetadataConfig": {"mode": metadata_mode},
                                      "metadata": {"disable-legacy-endpoints": "true"}},
                           "management": {"autoUpgrade": auto_upgrade, "autoRepair": auto_upgrade}}]}
    if workload_pool:
        data["workloadIdentityConfig"] = {"workloadPool": workload_pool}
    if channel:
        data["releaseChannel"] = {"channel": channel}
    return asset("container.googleapis.com/Cluster",
                 f"//container.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/clusters/{name}", data)


def log_sink(name: str, *, filter_text: str = "", include_children: bool = False, project_scoped: bool = True,
             disabled: bool = False) -> dict:
    parent = f"//logging.googleapis.com/projects/{PROJECT_ID}/sinks/{name}" if project_scoped else \
        f"//logging.googleapis.com/organizations/{ORG}/sinks/{name}"
    return asset("logging.googleapis.com/LogSink", parent,
                 {"name": name, "destination": "storage.googleapis.com/acme-audit", "filter": filter_text,
                  "includeChildren": include_children, "disabled": disabled},
                 project=PROJECT if project_scoped else "", location="global")


def log_metric(name: str, filter_text: str) -> dict:
    return asset("logging.googleapis.com/LogMetric", f"//logging.googleapis.com/projects/{PROJECT_ID}/metrics/{name}",
                 {"name": name, "filter": filter_text, "metricDescriptor": {"type": f"logging.googleapis.com/user/{name}"}},
                 location="global")


def alert_policy(name: str, metric: str, *, enabled: bool = True) -> dict:
    return asset("monitoring.googleapis.com/AlertPolicy",
                 f"//monitoring.googleapis.com/projects/{PROJECT_ID}/alertPolicies/{_stable_hash(name) % 10**9}",
                 {"displayName": name, "enabled": enabled, "conditions": [
                     {"displayName": name, "conditionThreshold": {
                         "filter": f'metric.type="logging.googleapis.com/user/{metric}" resource.type="global"',
                         "comparison": "COMPARISON_GT", "thresholdValue": 0}}]}, location="global")


def log_bucket(name: str = "_Default", *, retention_days: int = 365, locked: bool = True) -> dict:
    return asset("logging.googleapis.com/LogBucket",
                 f"//logging.googleapis.com/projects/{PROJECT_ID}/locations/global/buckets/{name}",
                 {"name": f"projects/{PROJECT_ID}/locations/global/buckets/{name}", "retentionDays": retention_days,
                  "locked": locked}, location="global")


def org_policy_asset(constraint: str, *, enforced: Optional[bool] = None, all_values: Optional[str] = None,
                     allowed: Sequence[str] = (), node: str = "project") -> dict:
    """One policy set on the project (``node='project'``) or the organization."""
    pol = {"constraint": f"constraints/{constraint}"}
    if enforced is not None:
        pol["booleanPolicy"] = {"enforced": enforced}
    else:
        lp = {}
        if all_values:
            lp["allValues"] = all_values
        if allowed:
            lp["allowedValues"] = list(allowed)
        pol["listPolicy"] = lp
    if node == "project":
        return asset(PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{PROJECT}", org_policy=[pol])
    return asset("cloudresourcemanager.googleapis.com/Organization",
                 f"//cloudresourcemanager.googleapis.com/organizations/{ORG}", org_policy=[pol], project="")


def run_service(name: str, *, sa: Optional[str] = "run-sa@acme-prod.iam.gserviceaccount.com",
                ingress: Optional[str] = "internal-and-cloud-load-balancing", binauthz: bool = True) -> dict:
    ann = {}
    if ingress:
        ann["run.googleapis.com/ingress"] = ingress
    if binauthz:
        ann["run.googleapis.com/binary-authorization"] = "default"
    data = {"metadata": {"name": name, "annotations": ann},
            "spec": {"template": {"spec": {"serviceAccountName": sa} if sa else {}}}}
    return asset("run.googleapis.com/Service",
                 f"//run.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/services/{name}", data)


def run_service_iam(name: str, *bindings) -> dict:
    return asset("run.googleapis.com/Service",
                 f"//run.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/services/{name}",
                 iam=iam_policy(*bindings))


def function(name: str, *, sa: Optional[str] = "fn-sa@acme-prod.iam.gserviceaccount.com",
             ingress: Optional[str] = "ALLOW_INTERNAL_ONLY", security_level: str = "SECURE_ALWAYS") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/locations/us-central1/functions/{name}",
            "httpsTrigger": {"url": f"https://us-central1-{PROJECT_ID}.cloudfunctions.net/{name}",
                             "securityLevel": security_level}, "runtime": "python312"}
    if sa:
        data["serviceAccountEmail"] = sa
    if ingress:
        data["ingressSettings"] = ingress
    return asset("cloudfunctions.googleapis.com/CloudFunction",
                 f"//cloudfunctions.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/functions/{name}", data)


def function_iam(name: str, *bindings) -> dict:
    return asset("cloudfunctions.googleapis.com/CloudFunction",
                 f"//cloudfunctions.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/functions/{name}",
                 iam=iam_policy(*bindings))


def notebook(name: str, *, no_public_ip: Optional[bool] = True, root_disabled: bool = True, shielded: bool = True,
             cmek: bool = True, sa: Optional[str] = "nb-sa@acme-prod.iam.gserviceaccount.com") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/locations/us-central1-a/instances/{name}",
            "metadata": {"notebook-disable-root": "true" if root_disabled else "false"},
            "shieldedInstanceConfig": {"enableSecureBoot": shielded, "enableVtpm": shielded,
                                       "enableIntegrityMonitoring": shielded}}
    if no_public_ip is not None:
        data["noPublicIp"] = no_public_ip
    if cmek:
        data["diskEncryption"] = "CMEK"
        data["kmsKey"] = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
    if sa:
        data["serviceAccount"] = sa
    return asset("notebooks.googleapis.com/Instance",
                 f"//notebooks.googleapis.com/projects/{PROJECT_ID}/locations/us-central1-a/instances/{name}",
                 data, location="us-central1-a")



def disk(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": name, "sizeGb": "100", "type": "zones/us-central1-a/diskTypes/pd-ssd"}
    if kms:
        data["diskEncryptionKey"] = {"kmsKeyName": kms}
    return asset("compute.googleapis.com/Disk",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/zones/us-central1-a/disks/{name}",
                 data, location="us-central1-a")


def snapshot(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": name, "sourceDisk": "zones/us-central1-a/disks/d"}
    if kms:
        data["snapshotEncryptionKey"] = {"kmsKeyName": kms}
    return asset("compute.googleapis.com/Snapshot",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/snapshots/{name}", data, location="global")


def instance_template(name: str, *, sa: str = "app-sa@acme-prod.iam.gserviceaccount.com",
                      scopes: Sequence[str] = ("https://www.googleapis.com/auth/logging.write",)) -> dict:
    return asset("compute.googleapis.com/InstanceTemplate",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/instanceTemplates/{name}",
                 {"name": name, "properties": {"machineType": "e2-medium",
                                               "serviceAccounts": [{"email": sa, "scopes": list(scopes)}]}},
                 location="global")


def ssl_policy(name: str, *, min_tls: str = "TLS_1_2", profile: str = "MODERN") -> dict:
    return asset("compute.googleapis.com/SslPolicy",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/sslPolicies/{name}",
                 {"name": name, "minTlsVersion": min_tls, "profile": profile}, location="global")


def https_proxy(name: str, *, policy: Optional[str] = "modern") -> dict:
    data = {"name": name, "urlMap": "global/urlMaps/web"}
    if policy:
        data["sslPolicy"] = f"https://www.googleapis.com/compute/v1/projects/{PROJECT_ID}/global/sslPolicies/{policy}"
    return asset("compute.googleapis.com/TargetHttpsProxy",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/targetHttpsProxies/{name}", data,
                 location="global")


def backend_service(name: str, *, scheme: str = "EXTERNAL_MANAGED", armor: Optional[str] = "edge") -> dict:
    data = {"name": name, "loadBalancingScheme": scheme, "protocol": "HTTPS"}
    if armor:
        data["securityPolicy"] = f"global/securityPolicies/{armor}"
    return asset("compute.googleapis.com/BackendService",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/backendServices/{name}", data,
                 location="global")


def security_policy(name: str, *, adaptive: Optional[bool] = True) -> dict:
    data = {"name": name, "type": "CLOUD_ARMOR"}
    if adaptive is not None:
        data["adaptiveProtectionConfig"] = {"layer7DdosDefenseConfig": {"enable": adaptive}}
    return asset("compute.googleapis.com/SecurityPolicy",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/global/securityPolicies/{name}", data,
                 location="global")


def address(name: str, *, status: str = "IN_USE", kind: str = "EXTERNAL") -> dict:
    return asset("compute.googleapis.com/Address",
                 f"//compute.googleapis.com/projects/{PROJECT_ID}/regions/us-central1/addresses/{name}",
                 {"name": name, "address": "34.1.2.3", "status": status, "addressType": kind})


def bq_table(dataset: str, name: str, *,
             kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"tableReference": {"datasetId": dataset, "tableId": name, "projectId": PROJECT_ID}}
    if kms:
        data["encryptionConfiguration"] = {"kmsKeyName": kms}
    return asset("bigquery.googleapis.com/Table",
                 f"//bigquery.googleapis.com/projects/{PROJECT_ID}/datasets/{dataset}/tables/{name}", data,
                 location="us")


def secret(name: str, *, rotation: bool = True, cmek: bool = True,
           replicas: Optional[Sequence[Tuple[str, bool]]] = None) -> dict:
    """``replicas``: user-managed replication, (location, under a customer-managed key)
    per replica; otherwise automatic replication under ``cmek``."""
    if replicas is not None:
        replication = {"userManaged": {"replicas": [
            dict({"location": loc},
                 **({"customerManagedEncryption": {"kmsKeyName": f"projects/p/locations/{loc}/k"}}
                    if key else {}))
            for loc, key in replicas]}}
    else:
        replication = {"automatic": ({"customerManagedEncryption": {"kmsKeyName": "projects/p/k"}}
                                     if cmek else {})}
    data = {"name": f"projects/{PROJECT}/secrets/{name}", "replication": replication}
    if rotation:
        data["rotation"] = {"rotationPeriod": "7776000s", "nextRotationTime": "2026-03-01T00:00:00Z"}
    return asset("secretmanager.googleapis.com/Secret",
                 f"//secretmanager.googleapis.com/projects/{PROJECT}/secrets/{name}", data, location="global")


def secret_iam(name: str, *bindings) -> dict:
    return asset("secretmanager.googleapis.com/Secret",
                 f"//secretmanager.googleapis.com/projects/{PROJECT}/secrets/{name}", iam=iam_policy(*bindings))


def topic(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/topics/{name}"}
    if kms:
        data["kmsKeyName"] = kms
    return asset("pubsub.googleapis.com/Topic", f"//pubsub.googleapis.com/projects/{PROJECT_ID}/topics/{name}",
                 data, location="global")


def topic_iam(name: str, *bindings) -> dict:
    return asset("pubsub.googleapis.com/Topic", f"//pubsub.googleapis.com/projects/{PROJECT_ID}/topics/{name}",
                 iam=iam_policy(*bindings))


def artifact_repo_iam(name: str, *bindings) -> dict:
    return asset("artifactregistry.googleapis.com/Repository",
                 f"//artifactregistry.googleapis.com/projects/{PROJECT_ID}/locations/us/repositories/{name}",
                 iam=iam_policy(*bindings))


def redis(name: str, *, auth: bool = True, tls: str = "SERVER_AUTHENTICATION") -> dict:
    return asset("redis.googleapis.com/Instance",
                 f"//redis.googleapis.com/projects/{PROJECT_ID}/locations/us-central1/instances/{name}",
                 {"name": name, "authEnabled": auth, "transitEncryptionMode": tls, "tier": "STANDARD_HA"})


def dataproc(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k",
             internal: bool = True) -> dict:
    cfg = {"gceClusterConfig": {"internalIpOnly": internal,
                                "serviceAccount": "dp@acme-prod.iam.gserviceaccount.com"}}
    if kms:
        cfg["encryptionConfig"] = {"gcePdKmsKeyName": kms}
    return asset("dataproc.googleapis.com/Cluster",
                 f"//dataproc.googleapis.com/projects/{PROJECT_ID}/regions/us-central1/clusters/{name}",
                 {"clusterName": name, "config": cfg})


def spanner_db(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/instances/i/databases/{name}", "state": "READY"}
    if kms:
        data["encryptionConfig"] = {"kmsKeyName": kms}
    return asset("spanner.googleapis.com/Database",
                 f"//spanner.googleapis.com/projects/{PROJECT_ID}/instances/i/databases/{name}", data,
                 location="us-central1")


def bigtable_cluster(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/instances/i/clusters/{name}", "state": "READY"}
    if kms:
        data["encryptionConfig"] = {"kmsKeyName": kms}
    return asset("bigtableadmin.googleapis.com/Cluster",
                 f"//bigtable.googleapis.com/projects/{PROJECT_ID}/instances/i/clusters/{name}", data,
                 location="us-central1-a")


def filestore(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": f"projects/{PROJECT_ID}/locations/us-central1-a/instances/{name}", "tier": "ENTERPRISE"}
    if kms:
        data["kmsKeyName"] = kms
    return asset("file.googleapis.com/Instance",
                 f"//file.googleapis.com/projects/{PROJECT_ID}/locations/us-central1-a/instances/{name}", data,
                 location="us-central1-a")


def appengine_app(*, iap: bool = True, number: str = PROJECT, project_id: str = PROJECT_ID) -> dict:
    return asset("appengine.googleapis.com/Application", f"//appengine.googleapis.com/apps/{project_id}",
                 {"name": f"apps/{project_id}", "id": project_id, "iap": {"enabled": iap}},
                 project=number, location="us-central")


def build_trigger(name: str, *, sa: Optional[str] =
                  f"projects/{PROJECT_ID}/serviceAccounts/build@acme-prod.iam.gserviceaccount.com") -> dict:
    data = {"name": name, "id": f"t-{_stable_hash(name) % 10**6}"}
    if sa:
        data["serviceAccount"] = sa
    return asset("cloudbuild.googleapis.com/BuildTrigger",
                 f"//cloudbuild.googleapis.com/projects/{PROJECT_ID}/locations/global/triggers/{name}", data,
                 location="global")


def notebook_template(name: str, *, internet: Optional[bool] = False) -> dict:
    data = {"name": f"projects/{PROJECT}/locations/us-central1/notebookRuntimeTemplates/{name}",
            "displayName": name}
    if internet is not None:
        data["networkSpec"] = {"enableInternetAccess": internet}
    return asset("aiplatform.googleapis.com/NotebookRuntimeTemplate",
                 f"//aiplatform.googleapis.com/projects/{PROJECT}/locations/us-central1/notebookRuntimeTemplates/{name}",
                 data)


def vertex_endpoint(name: str, *, kms: Optional[str] = "projects/p/locations/us/keyRings/r/cryptoKeys/k") -> dict:
    data = {"name": f"projects/{PROJECT}/locations/us-central1/endpoints/{name}", "displayName": name}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return asset("aiplatform.googleapis.com/Endpoint",
                 f"//aiplatform.googleapis.com/projects/{PROJECT}/locations/us-central1/endpoints/{name}", data)


def in_project(a: dict, number: str) -> dict:
    """The same asset, re-homed in another project (for the second project's rows)."""
    b = dict(a)
    b["ancestors"] = [f"projects/{number}", f"organizations/{ORG}"]
    b["name"] = a["name"].replace(f"/projects/{PROJECT}/", f"/projects/{number}/") \
                         .replace(f"/projects/{PROJECT_ID}/", f"/projects/{number}/")
    if "resource" in b:
        b["resource"] = dict(b["resource"])
        b["resource"]["parent"] = f"//cloudresourcemanager.googleapis.com/projects/{number}"
    return b


# ── estates ───────────────────────────────────────────────────────────────────
DEFAULT_SA = f"{PROJECT}-compute@developer.gserviceaccount.com"
DEV = "111111111111"
DEV_ID = "acme-dev"
BOOLEAN_CONSTRAINTS = (
    "iam.disableServiceAccountKeyUpload", "iam.automaticIamGrantsForDefaultServiceAccounts",
    "storage.uniformBucketLevelAccess", "storage.publicAccessPrevention", "compute.requireOsLogin",
    "compute.skipDefaultNetworkCreation", "compute.disableSerialPortAccess", "compute.requireShieldedVm",
    "compute.disableNestedVirtualization", "sql.restrictPublicIp", "sql.restrictAuthorizedNetworks",
    "compute.disableGuestAttributesAccess", "iam.disableCrossProjectServiceAccountUsage",
    "iam.disableServiceAccountKeyCreation")
PG_FLAGS = {"log_connections": "on", "log_disconnections": "on", "log_min_messages": "warning",
            "log_min_error_statement": "error", "log_min_duration_statement": "-1",
            "cloudsql.enable_pgaudit": "on"}
MSSQL_FLAGS = {"external scripts enabled": "off", "cross db ownership chaining": "off",
               "user connections": "200", "remote access": "off", "3625": "on",
               "contained database authentication": "off"}
METRIC_FILTERS = {
    "owner": 'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner"',
    "audit": 'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*',
    "role": 'resource.type="iam_role" AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" OR protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR protoPayload.methodName="google.iam.admin.v1.UpdateRole")',
    "fw": 'resource.type="gce_firewall_rule" AND (protoPayload.methodName:"compute.firewalls.patch" OR protoPayload.methodName:"compute.firewalls.insert" OR protoPayload.methodName:"compute.firewalls.delete")',
    "route": 'resource.type="gce_route" AND (protoPayload.methodName:"compute.routes.delete" OR protoPayload.methodName:"compute.routes.insert")',
    "net": 'resource.type="gce_network" AND (protoPayload.methodName:"compute.networks.insert" OR protoPayload.methodName:"compute.networks.patch" OR protoPayload.methodName:"compute.networks.delete" OR protoPayload.methodName:"compute.networks.removePeering" OR protoPayload.methodName:"compute.networks.addPeering")',
    "gcs": 'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"',
    "sql": 'protoPayload.methodName="cloudsql.instances.update"',
}


def hardened_estate() -> Dict[str, List[dict]]:
    """Every family populated with a configured resource, so each check has a PASS."""
    return _merge(_hardened_core(), "HARDENED")


def _hardened_core() -> Dict[str, List[dict]]:
    return {
        "projects": [project()],
        "resource_manager_iam": [project_iam(("roles/owner", "group:platform-admins@acme.com"),
                                             ("roles/viewer", "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"),
                                             audit=full_audit())],
        "org_policies": [org_policy_asset("iam.disableServiceAccountKeyCreation", enforced=True, node="org")]
        + [org_policy_asset(c, enforced=True) for c in BOOLEAN_CONSTRAINTS]
        + [org_policy_asset("compute.vmExternalIpAccess", all_values="DENY"),
           org_policy_asset("compute.restrictProtocolForwardingCreationForTypes", all_values="DENY"),
           org_policy_asset("iam.allowedPolicyMemberDomains", allowed=["C0123abc"]),
           org_policy_asset("essentialcontacts.allowedContactDomains", allowed=["@acme.com"])],
        "service_accounts": [service_account("app-sa@acme-prod.iam.gserviceaccount.com")],
        "service_account_keys": [sa_key("app-sa@acme-prod.iam.gserviceaccount.com", "k1", user_managed=False)],
        "service_account_iam": [service_account_iam("app-sa@acme-prod.iam.gserviceaccount.com",
                                                    ("roles/iam.serviceAccountUser", "group:deployers@acme.com"))],
        "custom_roles": [custom_role("viewerPlus", "storage.buckets.list", "compute.instances.list")],
        "api_keys": [api_key("k1", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}],
                                                 "browserKeyRestrictions": {"allowedReferrers": ["https://acme.com/*"]}}),
                     api_key("k-gone", deleted=True)],
        "essential_contacts": [essential_contact("security@acme.com", "SECURITY")],
        "enabled_services": [enabled_service("cloudasset.googleapis.com")],
        "buckets": [bucket("acme-data")],
        "bucket_iam": [bucket_iam("acme-data", ("roles/storage.objectViewer", "group:analysts@acme.com"))],
        "compute_projects": [compute_project()],
        "instances": [instance("web-1", metadata={"block-project-ssh-keys": "TRUE"}, confidential=True)],
        "instance_templates": [instance_template("web-tpl")],
        "disks": [disk("web-1-boot")],
        "snapshots": [snapshot("web-1-snap")],
        "firewalls": [firewall("allow-https-internal")],
        "networks": [network("prod")],
        "subnetworks": [subnetwork("prod")],
        "dns_zones": [dns_zone("acme")],
        # GCP-NET-44: a public record at a bucket the scope holds
        "dns_record_sets": [rrset("acme", "assets.acme.example.com", "CNAME",
                                  ["acme-data.storage.googleapis.com."])],
        "dns_policies": [dns_policy("logging", networks=("prod",))],
        "ssl_policies": [ssl_policy("modern")],
        "target_https_proxies": [https_proxy("web")],
        "backend_services": [backend_service("web-be")],
        "security_policies": [security_policy("edge")],
        "addresses": [address("web-ip")],
        "sql_instances": [sql_instance("pg-prod", flags=PG_FLAGS),
                          sql_instance("mysql-prod", version="MYSQL_8_0",
                                       flags={"skip_show_database": "on", "local_infile": "off"}),
                          sql_instance("mssql-prod", version="SQLSERVER_2019_STANDARD", flags=MSSQL_FLAGS)],
        "bq_datasets": [bq_dataset("analytics")],
        "bq_tables": [bq_table("analytics", "orders")],
        "kms_keys": [kms_key("data")],
        "kms_key_iam": [kms_key_iam("data", ("roles/cloudkms.cryptoKeyEncrypterDecrypter",
                                              "serviceAccount:service-1@gs-project-accounts.iam.gserviceaccount.com"))],
        "secrets": [secret("db-password")],
        "secret_iam": [secret_iam("db-password", ("roles/secretmanager.secretAccessor",
                                                  "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"))],
        "pubsub_topics": [topic("orders")],
        "pubsub_topic_iam": [topic_iam("orders", ("roles/pubsub.subscriber",
                                                  "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"))],
        "artifact_repo_iam": [artifact_repo_iam("images", ("roles/artifactregistry.reader",
                                                           "serviceAccount:gke-nodes@acme-prod.iam.gserviceaccount.com"))],
        "redis_instances": [redis("cache")],
        "dataproc_clusters": [dataproc("etl")],
        "spanner_databases": [spanner_db("ledger")],
        "bigtable_clusters": [bigtable_cluster("events-c1")],
        "filestore_instances": [filestore("share")],
        "gke_clusters": [gke_cluster("prod")],
        "log_sinks": [log_sink("all-logs")],
        "log_metrics": [log_metric(k, v) for k, v in METRIC_FILTERS.items()],
        "alert_policies": [alert_policy(f"alert-{k}", k) for k in METRIC_FILTERS],
        "log_buckets": [log_bucket()],
        "run_services": [run_service("api")],
        "run_service_iam": [run_service_iam("api", ("roles/run.invoker",
                                                    "serviceAccount:gw@acme-prod.iam.gserviceaccount.com"))],
        "functions": [function("hook")],
        "function_iam": [function_iam("hook", ("roles/cloudfunctions.invoker",
                                               "serviceAccount:gw@acme-prod.iam.gserviceaccount.com"))],
        "appengine": [appengine_app()],
        "cloudbuild_triggers": [build_trigger("main")],
        "notebook_instances": [notebook("ds-1")],
        "vertex_notebook_templates": [notebook_template("locked")],
        "vertex_endpoints": [vertex_endpoint("scoring")],
    }


def _extensions():
    """Every tests/_fake_gcp_ext_*.py module: ``HARDENED`` and ``EXPOSED`` dicts of
    family -> rows, merged into the estates below. A family module's fixture lives beside
    it, and nobody edits this file to add one."""
    import glob
    import importlib
    here = os.path.dirname(os.path.abspath(__file__))
    mods = []
    for path in sorted(glob.glob(os.path.join(here, "_fake_gcp_ext_*.py"))):
        name = os.path.basename(path)[:-3]
        mods.append(importlib.import_module(name))
    return mods


def _merge(estate: Dict[str, List[dict]], attr: str) -> Dict[str, List[dict]]:
    for mod in _extensions():
        for fam, rows in (getattr(mod, attr, None) or {}).items():
            estate.setdefault(fam, []).extend(rows() if callable(rows) else list(rows))
    return estate


def exposed_estate() -> Dict[str, List[dict]]:
    """The hardened estate plus one misconfigured resource per check, and a second
    project (acme-dev) that carries none of the project-level controls, so every check
    has a FAIL beside its PASS."""
    e = hardened_estate()
    e["projects"].append(project(DEV, DEV_ID))
    e["resource_manager_iam"].append(org_iam(
        ("roles/viewer", "allUsers"),
        ("roles/editor", f"serviceAccount:{DEFAULT_SA}"),
        ("roles/iam.serviceAccountUser", "user:dev@acme.com"),
        ("roles/owner", "user:someone@gmail.com"),
        ("roles/iam.serviceAccountAdmin", "group:ops@acme.com"),
        ("roles/iam.serviceAccountTokenCreator", "group:ops@acme.com"),
        ("roles/cloudkms.admin", "group:keys@acme.com"),
        ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "group:keys@acme.com")))
    e["resource_manager_iam"].append(project_iam(
        ("roles/owner", "group:dev-admins@acme.com"), number=DEV,
        audit=[{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}]))
    e["org_policies"] += [in_project(org_policy_asset(c, enforced=False), DEV) for c in BOOLEAN_CONSTRAINTS]
    e["org_policies"] += [in_project(org_policy_asset(c, all_values="ALLOW"), DEV) for c in (
        "compute.vmExternalIpAccess", "compute.restrictProtocolForwardingCreationForTypes",
        "iam.allowedPolicyMemberDomains", "essentialcontacts.allowedContactDomains")]
    e["service_account_keys"].append(sa_key("app-sa@acme-prod.iam.gserviceaccount.com", "k-old",
                                            valid_after="2024-01-01T00:00:00Z"))
    e["service_account_iam"].append(service_account_iam(
        "ci@acme-prod.iam.gserviceaccount.com",
        ("roles/iam.serviceAccountTokenCreator", "allAuthenticatedUsers")))
    e["custom_roles"].append(custom_role("escalator", "iam.serviceAccountKeys.create", "storage.buckets.list"))
    e["api_keys"].append(api_key("k-open", create_time="2024-01-01T00:00:00Z"))
    # R-72: two halves of the internet, neither of them /0
    e["api_keys"].append(api_key("k-split", restrictions={
        "apiTargets": [{"service": "maps.googleapis.com"}],
        "serverKeyRestrictions": {"allowedIps": ["0.0.0.0/1", "128.0.0.0/1"]}}))
    e["enabled_services"].append(in_project(enabled_service("cloudasset.googleapis.com", state="DISABLED"), DEV))
    e["buckets"].append(bucket("acme-public", ubla=False, pap="inherited", versioning=False,
                               log_bucket=None, kms=None, retention_locked=False, lifecycle=False,
                               soft_delete_seconds=0, labels={}, acl_public=True, website=True))
    e["buckets"].append(bucket("acme-selflog", log_bucket="acme-selflog", lifecycle=False))
    # R-74: inherited in a project whose storage.publicAccessPrevention is explicitly off
    # (acme-public is inherited too, under acme-prod's enforced policy: a PASS)
    e["buckets"].append(in_project(bucket("acme-dev-inherit", pap="inherited"), DEV))
    e["bucket_iam"].append(bucket_iam("acme-public", ("roles/storage.objectViewer", "allUsers"),
                                      ("roles/storage.objectCreator", "allAuthenticatedUsers")))
    e["compute_projects"].append(compute_project(oslogin="FALSE", number=DEV, project_id=DEV_ID))
    e["instances"].append(instance("legacy-1", sa=DEFAULT_SA,
                                   scopes=("https://www.googleapis.com/auth/cloud-platform",),
                                   public_ip=True, metadata={"serial-port-enable": "true"},
                                   can_ip_forward=True, shielded=False))
    e["instance_templates"].append(instance_template("legacy-tpl", sa=DEFAULT_SA))
    e["disks"].append(disk("legacy-boot", kms=None))
    e["snapshots"].append(snapshot("legacy-snap", kms=None))
    e["firewalls"] += [
        firewall("open-ssh", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp", "ports": ["22"]},),
                 logging=False),
        firewall("open-rdp", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp", "ports": ["3389"]},)),
        firewall("open-all", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "all"},)),
        firewall("open-redis", sources=("0.0.0.0/0",),
                 allowed=({"IPProtocol": "tcp", "ports": ["6379", "27017"]},))]
    e["networks"] += [network("default", auto=True)]
    e["subnetworks"].append(subnetwork("legacy", flow_logs=False, pga=False))
    e["dns_zones"].append(dns_zone("old", dnssec="off", algorithms=("rsasha1", "rsasha1")))
    # GCP-NET-44: a public record at a bucket no project in the scope holds
    e["dns_record_sets"].append(rrset("old", "files.old.example.com", "CNAME",
                                      ["acme-orphaned-assets.storage.googleapis.com."]))
    e["ssl_policies"].append(ssl_policy("legacy", min_tls="TLS_1_0", profile="COMPATIBLE"))
    e["target_https_proxies"].append(https_proxy("legacy-web", policy=None))
    e["backend_services"].append(backend_service("legacy-be", armor=None))
    e["security_policies"].append(security_policy("static", adaptive=False))
    e["addresses"].append(address("orphan-ip", status="RESERVED"))
    e["sql_instances"] += [
        sql_instance("mysql-legacy", version="MYSQL_8_0", public_ip=True, authorized=("0.0.0.0/0",),
                     ssl_mode="ALLOW_UNENCRYPTED_AND_ENCRYPTED", backups=False, pitr=False,
                     deletion_protection=False, kms=None, flags={"local_infile": "on"},
                     password_policy=False, availability="ZONAL"),
        sql_instance("pg-legacy", flags={"log_min_duration_statement": "500",
                                         "log_min_messages": "error",
                                         "log_min_error_statement": "panic",
                                         "log_error_verbosity": "verbose", "log_hostname": "on",
                                         "log_parser_stats": "on", "log_planner_stats": "on",
                                         "log_executor_stats": "on", "log_statement_stats": "on"}),
        sql_instance("mssql-legacy", version="SQLSERVER_2019_STANDARD",
                     flags={"external scripts enabled": "on", "cross db ownership chaining": "on",
                            "user options": "16", "remote access": "on", "3625": "off",
                            "contained database authentication": "on"})]
    e["bq_datasets"].append(bq_dataset("public", access=({"role": "READER", "specialGroup": "allAuthenticatedUsers"},),
                                       kms=None))
    e["bq_tables"].append(bq_table("public", "leak", kms=None))
    e["kms_keys"].append(kms_key("stale", rotation=None))
    e["kms_key_iam"].append(kms_key_iam("stale", ("roles/cloudkms.cryptoKeyDecrypter", "allUsers")))
    e["secrets"].append(secret("legacy-token", rotation=False, cmek=False))
    # R-73: one replica of two under a customer-managed key
    e["secrets"].append(secret("half-cmek", replicas=(("us-central1", True), ("europe-west1", False))))
    e["secret_iam"].append(secret_iam("legacy-token", ("roles/secretmanager.secretAccessor", "allUsers")))
    e["pubsub_topics"].append(topic("open-events", kms=None))
    e["pubsub_topic_iam"].append(topic_iam("open-events", ("roles/pubsub.publisher", "allUsers")))
    e["artifact_repo_iam"].append(artifact_repo_iam("public-images", ("roles/artifactregistry.reader", "allUsers")))
    e["redis_instances"].append(redis("open-cache", auth=False, tls="DISABLED"))
    e["dataproc_clusters"].append(dataproc("legacy-etl", kms=None, internal=False))
    e["spanner_databases"].append(spanner_db("legacy-ledger", kms=None))
    e["bigtable_clusters"].append(bigtable_cluster("legacy-c1", kms=None))
    e["filestore_instances"].append(filestore("legacy-share", kms=None))
    e["gke_clusters"].append(gke_cluster(
        "legacy", private_nodes=False, authorized=(), abac=True, client_cert=True, workload_pool=None,
        shielded=False, dataplane_v2=False, binauthz=False, channel=None, node_sa="default",
        auto_upgrade=False, image="UBUNTU_CONTAINERD", metadata_mode="GCE_METADATA",
        secrets_encrypted=False, dashboard=True, groups=False, intranode=False, logging=False))
    e["log_buckets"].append(log_bucket("short", retention_days=30, locked=False))
    e["run_services"].append(run_service("legacy-api", sa=DEFAULT_SA, ingress="all", binauthz=False))
    e["run_service_iam"].append(run_service_iam("legacy-api", ("roles/run.invoker", "allUsers")))
    e["functions"].append(function("public-hook", sa=None, ingress="ALLOW_ALL", security_level="SECURE_OPTIONAL"))
    e["function_iam"].append(function_iam("public-hook", ("roles/cloudfunctions.invoker", "allUsers")))
    e["appengine"].append(appengine_app(iap=False, number=DEV, project_id=DEV_ID))
    e["cloudbuild_triggers"].append(build_trigger("legacy", sa=None))
    e["notebook_instances"].append(notebook("ds-open", no_public_ip=False, root_disabled=False, shielded=False,
                                            cmek=False, sa=DEFAULT_SA))
    e["vertex_notebook_templates"].append(notebook_template("open", internet=True))
    e["vertex_endpoints"].append(vertex_endpoint("legacy-scoring", kms=None))
    return _merge(e, "EXPOSED")
