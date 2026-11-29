#!/usr/bin/env python3
"""cnapp_iac_gcp.py — Google Cloud IaC checks: Terraform ``google`` provider (P1.3).

A ``google_*`` block becomes the Cloud Asset Inventory record it will be once applied
(``AssetRecord``: the resource's REST JSON in ``data``, its IAM policy in ``iam``), and the
record goes to the LIVE check, read from ``gcp_checks.CHECKS`` / ``PROJECT_CHECKS``. So an
IaC ``GCP-SQL-02`` and a live ``GCP-SQL-02`` are one decision over one shape.

An absent attribute is the provider's default (``ip_configuration`` left out of a Cloud SQL
instance deploys a public IPv4 address; a node pool without a ``management`` block
auto-repairs and auto-upgrades). A grant made by a SEPARATE resource is judged on that
resource: ``google_storage_bucket_iam_member { member = "allUsers" }`` is the public
bucket, attributed to the line that makes it public. A ``google_*_iam_policy`` whose
``policy_data`` comes from a ``data "google_iam_policy"`` block in the module is read
through it.

What a module cannot know is not established rather than guessed:
  * project metadata (OS Login, project-wide SSH keys, the serial console) when no
    ``google_compute_project_metadata`` resource is in the module;
  * a node pool's metadata mode when its cluster is not in the module.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import gcp_checks
from engine import cnapp_iac as I
from engine.aws_codetocloud import Unresolved, tf_reference
from engine.gcp_inventory import AssetRecord

FMT = I.TERRAFORM

#: family -> live check ids, in report order
FAMILY_CHECKS: Dict[str, Tuple[str, ...]] = {
    # GCP-STG-03 (public access prevention) is not here: in Terraform the setting is
    # "enforced" (a pass) or "inherited", which the organization policy decides and the
    # file cannot show. A check that can never fail from a file is not registered.
    "buckets": ("GCP-STG-02", "GCP-STG-04", "GCP-STG-12"),
    "bucket_iam": ("GCP-STG-01", "GCP-STG-14"),
    "instances": ("GCP-VM-01", "GCP-VM-02", "GCP-VM-39", "GCP-VM-03", "GCP-VM-05",
                  "GCP-VM-06", "GCP-VM-07", "GCP-VM-08", "GCP-VM-15"),
    "firewalls": ("GCP-NET-03", "GCP-NET-04", "GCP-NET-05", "GCP-NET-06", "GCP-NET-18",
                  "GCP-NET-21", "GCP-NET-22", "GCP-NET-23", "GCP-NET-24", "GCP-NET-25",
                  "GCP-NET-26"),
    "sql_instances": ("GCP-SQL-01", "GCP-SQL-02", "GCP-SQL-03", "GCP-SQL-04", "GCP-SQL-06",
                      "GCP-SQL-10", "GCP-SQL-11", "GCP-SQL-12", "GCP-SQL-13", "GCP-SQL-14",
                      "GCP-SQL-15", "GCP-SQL-16", "GCP-SQL-17", "GCP-SQL-18", "GCP-SQL-19",
                      "GCP-SQL-20", "GCP-SQL-21", "GCP-SQL-22", "GCP-SQL-23", "GCP-SQL-24",
                      "GCP-SQL-25", "GCP-SQL-26", "GCP-SQL-36"),
    "gke_clusters": ("GCP-GKE-01", "GCP-GKE-02", "GCP-GKE-03", "GCP-GKE-04", "GCP-GKE-05",
                     "GCP-GKE-07", "GCP-GKE-08"),
    "gke_pools": ("GCP-GKE-06", "GCP-GKE-11", "GCP-GKE-15"),
    "kms_keys": ("GCP-KMS-01",),
    "kms_key_iam": ("GCP-KMS-02",),
    "bq_datasets": ("GCP-BQ-01",),
    "resource_manager_iam": ("GCP-IAM-01",),
    "run_service_iam": ("GCP-RUN-01",),
    "function_iam": ("GCP-FN-01",),
}

_SQL_FLAG = "Cloud SQL database flag not set as CIS recommends"
TITLES = {
    "GCP-STG-01": "Bucket IAM grants a role to allUsers / allAuthenticatedUsers",
    "GCP-STG-02": "Bucket does not enforce uniform bucket-level access",
    "GCP-STG-04": "Bucket object versioning is off",
    "GCP-STG-12": "Bucket is configured as a static website",
    "GCP-STG-14": "Bucket IAM grants a WRITE role to the public",
    "GCP-VM-01": "Instance runs as the Compute Engine default service account",
    "GCP-VM-02": "Instance runs as the default service account with the cloud-platform scope",
    "GCP-VM-39": "Instance service account (not the default one) has the cloud-platform scope",
    "GCP-VM-03": "Instance accepts project-wide SSH keys",
    "GCP-VM-05": "Instance enables the interactive serial console",
    "GCP-VM-06": "Instance enables IP forwarding",
    "GCP-VM-07": "Instance is not a Shielded VM (Secure Boot, vTPM, integrity monitoring)",
    "GCP-VM-08": "Instance has a public IP address",
    "GCP-VM-15": "Instance metadata turns OS Login off",
    "GCP-NET-03": "Firewall allows SSH (22) from the internet",
    "GCP-NET-04": "Firewall allows RDP (3389) from the internet",
    "GCP-NET-05": "Firewall allows every port from the internet",
    "GCP-NET-06": "Firewall allows a sensitive service port from the internet",
    "GCP-NET-18": "Firewall internet ingress names no target",
    "GCP-NET-21": "Firewall allows a database or cache port from the internet",
    "GCP-NET-22": "Firewall allows a remote-administration port from the internet",
    "GCP-NET-23": "Firewall allows a Kubernetes control-plane or node port from the internet",
    "GCP-NET-24": "Firewall allows the Docker daemon or a registry port from the internet",
    "GCP-NET-25": "Firewall allows a mail or DNS port from the internet",
    "GCP-NET-26": "Firewall allows a Windows file-sharing or directory port from the internet",
    "GCP-SQL-01": "Cloud SQL instance has a public IP address",
    "GCP-SQL-02": "Cloud SQL authorized network covers the internet",
    "GCP-SQL-03": "Cloud SQL does not require encrypted connections",
    "GCP-SQL-04": "Cloud SQL automated backups are off",
    "GCP-SQL-06": "Cloud SQL deletion protection is off",
    "GCP-SQL-36": "Cloud SQL IAM database authentication is off",
    "GCP-GKE-01": "GKE nodes have public IP addresses",
    "GCP-GKE-02": "GKE control plane is reachable from any address",
    "GCP-GKE-03": "GKE legacy ABAC is enabled",
    "GCP-GKE-04": "GKE issues a client certificate or has basic auth",
    "GCP-GKE-05": "GKE Workload Identity is not enabled",
    "GCP-GKE-06": "GKE node pool runs as the Compute Engine default service account",
    "GCP-GKE-07": "GKE Shielded nodes are disabled",
    "GCP-GKE-08": "GKE network policy enforcement is off",
    "GCP-GKE-11": "GKE node pool auto-upgrade or auto-repair is off",
    "GCP-GKE-15": "GKE node pool exposes the metadata server to pods",
    "GCP-KMS-01": "KMS key rotation is off or longer than 90 days",
    "GCP-KMS-02": "KMS key IAM grants a role to the public",
    "GCP-BQ-01": "BigQuery dataset is public",
    "GCP-IAM-01": "Project/folder/organization IAM grants a role to the public",
    "GCP-RUN-01": "Cloud Run service is invokable by allUsers",
    "GCP-FN-01": "Cloud Function is invokable by the public",
}
for _cid in ("GCP-SQL-%02d" % n for n in range(10, 27)):
    TITLES.setdefault(_cid, _SQL_FLAG)

for _fam, _ids in FAMILY_CHECKS.items():
    for _cid in _ids:
        if _cid not in gcp_checks.CHECKS and _cid not in gcp_checks.PROJECT_CHECKS:
            raise ValueError(f"{_cid} is not a live GCP check")
        I.define(FMT, _cid, TITLES[_cid], provider="gcp", live=gcp_checks.DEFS[_cid])

#: Terraform's short scope aliases expand under this path, which is what the live check
#: recognises (``gcp_common.is_cloud_platform_scope`` matches the suffix).
_SCOPE_PREFIX = "/auth/"
DEFAULT_SA = "PROJECT_NUMBER-compute@developer.gserviceaccount.com"


# ── running the live checks ───────────────────────────────────────────────────
def _report(sink: I.Sink, family: str, rec: AssetRecord, res: I.TfResource,
            *, project: Optional[AssetRecord] = None, only: Sequence[str] = ()) -> None:
    for cid in FAMILY_CHECKS[family]:
        if only and cid not in only:
            continue
        if cid in gcp_checks.CHECKS:
            got, touched, err = I.run_record(gcp_checks.CHECKS[cid][1], rec)
        else:
            got, touched, err = _project_check(cid, rec, project)
        if err:
            sink.gap(res.file, FMT, f"{cid} could not be evaluated on {res.address}: {err}")
            continue
        sink.verdict(FMT, cid, res.file, res.line, res.address, got, touched)


#: The project metadata keys the instance checks fall back to. When the project's metadata
#: is not in the module, every combination of them is tried (absent, TRUE, FALSE: 27
#: worlds), and a verdict stands only if it is the same in all of them. Exact for these
#: checks, which read no other project key -- unlike "it read the unknown, so it is open",
#: which left an instance that blocks project keys itself undecided because the live check
#: happens to look at the project's OS Login first.
PROJECT_KEYS = ("enable-oslogin", "block-project-ssh-keys", "serial-port-enable")
_PROJECT_UNKNOWN = "the project's metadata, which this module does not set"


def _project_worlds():
    from itertools import product
    for combo in product((None, "TRUE", "FALSE"), repeat=len(PROJECT_KEYS)):
        yield [{"key": k, "value": v} for k, v in zip(PROJECT_KEYS, combo) if v is not None]


def _project_check(cid: str, rec: AssetRecord, project: Optional[AssetRecord]):
    """A project check over one instance. ``project`` None: the module does not set the
    project's metadata, so the verdict is decided over every world it could be."""
    if project is None:
        verdicts = set()
        last = None
        for world in _project_worlds():
            proj = _rec(I.TfResource("google_compute_project_metadata", "project", {}, "", 0),
                        "compute.googleapis.com/Project",
                        {"commonInstanceMetadata": {"items": world}})
            got, touched, err = _project_check(cid, rec, proj)
            if err:
                return None, [], err
            if touched:
                return None, touched, ""
            verdicts.add(got[0] if got else None)
            last = got
        if len(verdicts) == 1:
            return last, [], ""
        return None, [Unresolved(_PROJECT_UNKNOWN)], ""
    touched: List[str] = []
    inv = {"instances": [I.track_record(rec, touched)],
           "compute_projects": [I.track_record(project, touched)] if project else []}
    try:
        rows = gcp_checks.PROJECT_CHECKS[cid][1]("iac", inv, None)
    except Exception as e:                              # noqa: BLE001
        if touched:
            return None, touched, ""
        return None, [], f"{type(e).__name__}: {e}"
    for status, rid, msg in rows:
        if rid == rec.id:
            return (status, str(msg).rsplit(" | ", 1)[0]), touched, ""
    return None, touched, ""


def _rec(res: I.TfResource, asset_type: str, data: Mapping, iam: Mapping = None,
         name=None) -> AssetRecord:
    n = name if isinstance(name, str) and not isinstance(name, Unresolved) else res.address
    return AssetRecord(id=res.address, name=n, asset_type=asset_type, project="",
                       scope_uid="iac", location="", data=data, iam=iam or {})


class _G:
    def __init__(self, res: I.TfResource, m: I.TfModule):
        self.res, self.m, self.b = res, m, res.body

    def get(self, *names, default=None):
        for n in names:
            if n in self.b:
                return self.m.resolve(self.b[n])
        return default

    def block(self, name, body=None):
        return I.first_block(self.b if body is None else body, name)


def _strs(v):
    if isinstance(v, Unresolved) or v is None:
        return v
    return [str(x) for x in v] if isinstance(v, list) else v


def _metadata_items(md):
    """A Terraform metadata map as Compute Engine's ``items`` list (a bool written
    unquoted is the string GCE stores)."""
    if isinstance(md, Unresolved):
        return md
    if not isinstance(md, Mapping):
        return []
    out = []
    for k, v in md.items():
        if isinstance(v, Unresolved):
            out.append({"key": k, "value": v})
        else:
            out.append({"key": k, "value": str(v).lower() if isinstance(v, bool) else str(v)})
    return out


def _service_account_email(v, m: I.TfModule):
    """An email for the live default-account test: a reference to a
    ``google_service_account`` in the module is a dedicated account."""
    if v is None:
        return DEFAULT_SA
    ref = tf_reference(v)
    if ref and ref[0] == "google_service_account":
        acct = m.get(ref[0], ref[1])
        aid = m.resolve(acct.body.get("account_id")) if acct else None
        aid = aid if isinstance(aid, str) and not isinstance(aid, Unresolved) else ref[1]
        return f"{aid}@iac.iam.gserviceaccount.com"
    if isinstance(v, str) and v.strip().lower() == "default":
        return DEFAULT_SA
    return v


# ── storage ───────────────────────────────────────────────────────────────────
def _bucket(g: _G) -> AssetRecord:
    data: dict = {"iamConfiguration": {
        "uniformBucketLevelAccess": {"enabled": g.get("uniform_bucket_level_access",
                                                      default=False)},
        "publicAccessPrevention": g.get("public_access_prevention", default="inherited")}}
    ver = g.block("versioning")
    if isinstance(ver, Unresolved):
        data["versioning"] = ver
    elif isinstance(ver, Mapping):
        data["versioning"] = {"enabled": g.m.resolve(ver.get("enabled", False))}
    web = g.block("website")
    if isinstance(web, Unresolved):
        data["website"] = web
    elif isinstance(web, Mapping):
        data["website"] = {"mainPageSuffix": g.m.resolve(web.get("main_page_suffix")),
                           "notFoundPage": g.m.resolve(web.get("not_found_page"))}
    return _rec(g.res, "storage.googleapis.com/Bucket", data, name=g.get("name"))


# ── IAM-carrying resources ────────────────────────────────────────────────────
#: Terraform IAM resource type -> the live family whose check judges the policy
IAM_FAMILIES: Dict[str, str] = {}
for _base, _fam in (("google_storage_bucket", "bucket_iam"),
                    ("google_kms_crypto_key", "kms_key_iam"),
                    ("google_project", "resource_manager_iam"),
                    ("google_folder", "resource_manager_iam"),
                    ("google_organization", "resource_manager_iam"),
                    ("google_cloud_run_service", "run_service_iam"),
                    ("google_cloud_run_v2_service", "run_service_iam"),
                    ("google_cloudfunctions_function", "function_iam"),
                    ("google_cloudfunctions2_function", "function_iam")):
    for _suffix in ("_iam_member", "_iam_binding", "_iam_policy"):
        IAM_FAMILIES[_base + _suffix] = _fam


def _iam_bindings(g: _G):
    """The bindings an IAM resource writes, as a policy's ``bindings`` list."""
    rtype = g.res.type
    if rtype.endswith("_iam_member"):
        return [{"role": g.get("role"), "members": [g.get("member")]}]
    if rtype.endswith("_iam_binding"):
        return [{"role": g.get("role"), "members": g.get("members", default=[])}]
    pd = g.get("policy_data")
    ref = tf_reference(pd)
    if ref is None:
        # ``data.google_iam_policy.x.policy_data`` is a data source, not a resource
        mm = re.fullmatch(r"data\.google_iam_policy\.([A-Za-z_][\w-]*)\.policy_data",
                          str(pd or "").strip())
        body = g.m.data.get(("google_iam_policy", mm.group(1))) if mm else None
        if body is None:
            return Unresolved(str(pd))
        bl = I.blocks(body, "binding")
        if isinstance(bl, Unresolved):
            return bl
        return [{"role": g.m.resolve(b.get("role")), "members": g.m.resolve(b.get("members", []))}
                for b in bl]
    return Unresolved(str(pd))


def _dataset_access(g: _G) -> AssetRecord:
    acc = g.res.body.get("access")
    if isinstance(acc, Unresolved):
        access = acc
    else:
        access = []
        for a in I.blocks(g.res.body, "access"):
            access.append({"role": g.m.resolve(a.get("role")),
                           "specialGroup": g.m.resolve(a.get("special_group")),
                           "iamMember": g.m.resolve(a.get("iam_member"))})
    return _rec(g.res, "bigquery.googleapis.com/Dataset", {"access": access},
                name=g.get("dataset_id"))


# ── compute ───────────────────────────────────────────────────────────────────
def _instance(g: _G) -> AssetRecord:
    data: dict = {"canIpForward": g.get("can_ip_forward", default=False),
                  "metadata": {"items": _metadata_items(g.get("metadata", default={}))}}
    sa = g.block("service_account")
    if isinstance(sa, Unresolved):
        data["serviceAccounts"] = sa
    elif isinstance(sa, Mapping):
        scopes = g.m.resolve(sa.get("scopes", []))
        if not isinstance(scopes, Unresolved):
            scopes = [s if "/" in str(s) else _SCOPE_PREFIX + str(s) for s in scopes]
        data["serviceAccounts"] = [{"email": _service_account_email(
            g.m.resolve(sa.get("email")), g.m), "scopes": scopes}]
    sh = g.block("shielded_instance_config")
    if isinstance(sh, Unresolved):
        data["shieldedInstanceConfig"] = sh
    else:
        sh = sh or {}
        data["shieldedInstanceConfig"] = {
            "enableSecureBoot": g.m.resolve(sh.get("enable_secure_boot", False)),
            "enableVtpm": g.m.resolve(sh.get("enable_vtpm", True)),
            "enableIntegrityMonitoring": g.m.resolve(sh.get("enable_integrity_monitoring", True))}
    nics = I.blocks(g.res.body, "network_interface")
    if isinstance(nics, Unresolved):
        data["networkInterfaces"] = nics
    else:
        out = []
        for n in nics:
            ac = I.blocks(n, "access_config")
            v6 = I.blocks(n, "ipv6_access_config")
            out.append({"accessConfigs": ac if isinstance(ac, Unresolved)
                        else [{"name": "external"} for _ in ac],
                        "ipv6AccessConfigs": v6 if isinstance(v6, Unresolved)
                        else [{"externalIpv6": "external-ipv6"} for _ in v6]})
        data["networkInterfaces"] = out
    return _rec(g.res, "compute.googleapis.com/Instance", data, name=g.get("name"))


def _project_metadata(m: I.TfModule) -> Optional[AssetRecord]:
    """The project's Compute Engine metadata as far as this module sets it, or None when
    it sets none (it lives somewhere this scan cannot see, and the project checks are then
    decided over every value it could hold)."""
    if not m.of_type("google_compute_project_metadata", "google_compute_project_metadata_item"):
        return None
    items: list = []
    for r in m.of_type("google_compute_project_metadata"):
        md = _metadata_items(m.resolve(r.body.get("metadata", {})))
        if isinstance(md, Unresolved):
            items = md
            break
        items += md
    if not isinstance(items, Unresolved):
        for r in m.of_type("google_compute_project_metadata_item"):
            k, v = m.resolve(r.body.get("key")), m.resolve(r.body.get("value"))
            if isinstance(k, Unresolved):
                items = k
                break
            items.append({"key": k, "value": v if isinstance(v, Unresolved) else str(v)})
    if isinstance(items, Unresolved):
        # A LIST holding the unknown, so that only a check which actually falls back to
        # the project (the instance leaves the key unset) reads it: the live project
        # checks fetch the project's items before they know whether they need them.
        items = [items]
    res = I.TfResource("google_compute_project_metadata", "project", {}, "", 0)
    return _rec(res, "compute.googleapis.com/Project",
                {"commonInstanceMetadata": {"items": items}})


def _firewall(g: _G) -> AssetRecord:
    direction = g.get("direction", default="INGRESS")
    src = g.get("source_ranges")
    if src is None and g.get("source_tags") is None and g.get("source_service_accounts") is None \
            and str(direction).upper() == "INGRESS":
        src = ["0.0.0.0/0"]                          # GCP's default source for ingress

    def rules(kind):
        bl = I.blocks(g.res.body, kind)
        if isinstance(bl, Unresolved):
            return bl
        out = []
        for b in bl:
            row = {"IPProtocol": g.m.resolve(b.get("protocol"))}
            if "ports" in b:
                row["ports"] = _strs(g.m.resolve(b["ports"]))
            out.append(row)
        return out

    data = {"direction": direction, "disabled": g.get("disabled", default=False),
            "sourceRanges": _strs(src) or [], "allowed": rules("allow"),
            "denied": rules("deny"),
            "targetTags": g.get("target_tags", default=[]),
            "targetServiceAccounts": g.get("target_service_accounts", default=[])}
    if not data["denied"]:
        data.pop("denied")
    return _rec(g.res, "compute.googleapis.com/Firewall", data, name=g.get("name"))


# ── Cloud SQL ─────────────────────────────────────────────────────────────────
def _sql(g: _G) -> AssetRecord:
    s = g.block("settings")
    data: dict = {"databaseVersion": g.get("database_version")}
    if isinstance(s, Unresolved):
        data["settings"] = s
        return _rec(g.res, "sqladmin.googleapis.com/Instance", data, name=g.get("name"))
    s = s or {}
    r = g.m.resolve
    ipc = I.first_block(s, "ip_configuration")
    if isinstance(ipc, Unresolved):
        ip = ipc
    else:
        ipc = ipc or {}
        nets = I.blocks(ipc, "authorized_networks")
        ip = {"ipv4Enabled": r(ipc.get("ipv4_enabled", True)),
              "authorizedNetworks": nets if isinstance(nets, Unresolved)
              else [{"value": r(n.get("value"))} for n in nets],
              "requireSsl": r(ipc.get("require_ssl", False))}
        if "ssl_mode" in ipc:
            ip["sslMode"] = r(ipc["ssl_mode"])
    settings: dict = {"ipConfiguration": ip,
                      "deletionProtectionEnabled": r(s.get("deletion_protection_enabled",
                                                           False))}
    bc = I.first_block(s, "backup_configuration")
    if isinstance(bc, Unresolved):
        settings["backupConfiguration"] = bc
    elif isinstance(bc, Mapping):
        settings["backupConfiguration"] = {
            "enabled": r(bc.get("enabled", False)),
            "binaryLogEnabled": r(bc.get("binary_log_enabled", False)),
            "pointInTimeRecoveryEnabled": r(bc.get("point_in_time_recovery_enabled", False))}
    flags = I.blocks(s, "database_flags")
    settings["databaseFlags"] = flags if isinstance(flags, Unresolved) else [
        {"name": r(f.get("name")),
         "value": r(f.get("value")) if isinstance(r(f.get("value")), Unresolved)
         else str(r(f.get("value")))} for f in flags]
    data["settings"] = settings
    return _rec(g.res, "sqladmin.googleapis.com/Instance", data, name=g.get("name"))


# ── GKE ───────────────────────────────────────────────────────────────────────
def _metadata_mode(mode):
    if isinstance(mode, Unresolved) or mode is None:
        return mode
    return "GKE_METADATA" if str(mode) in ("GKE_METADATA", "GKE_METADATA_SERVER") else str(mode)


def _pool(body: Mapping, name, cluster_wi, m: I.TfModule) -> dict:
    """A node pool as the GKE API reports it in ``nodePools``."""
    r = m.resolve
    nc = I.first_block(body, "node_config")
    if isinstance(nc, Unresolved):
        config = nc
    else:
        nc = nc or {}
        wmc = I.first_block(nc, "workload_metadata_config")
        if isinstance(wmc, Unresolved):
            mode = wmc
        elif isinstance(wmc, Mapping):
            mode = _metadata_mode(r(wmc.get("mode", wmc.get("node_metadata"))))
        elif cluster_wi is True:
            mode = "GKE_METADATA"                 # GKE's default under Workload Identity
        elif cluster_wi is False:
            mode = ""
        else:
            mode = Unresolved("the cluster's Workload Identity setting (the cluster is not "
                              "in this module)")
        md = r(nc.get("metadata", {}))
        config = {"serviceAccount": _service_account_email(r(nc.get("service_account")), m),
                  "workloadMetadataConfig": {"mode": mode},
                  "metadata": md if isinstance(md, (Mapping, Unresolved)) else {}}
        if config["serviceAccount"] == DEFAULT_SA:
            config["serviceAccount"] = "default"
    mg = I.first_block(body, "management")
    if isinstance(mg, Unresolved):
        mgmt = mg
    else:
        mg = mg or {}
        mgmt = {"autoUpgrade": r(mg.get("auto_upgrade", True)),
                "autoRepair": r(mg.get("auto_repair", True))}
    return {"name": name, "config": config, "management": mgmt}


def _cluster_wi(body: Mapping, m: I.TfModule):
    """Whether the cluster runs Workload Identity: True, False, or unresolved."""
    if m.resolve(body.get("enable_autopilot")) is True:
        return True
    wic = I.first_block(body, "workload_identity_config")
    if isinstance(wic, Unresolved):
        return wic
    if not isinstance(wic, Mapping):
        return False
    pool = m.resolve(wic.get("workload_pool", wic.get("identity_namespace")))
    return pool if isinstance(pool, Unresolved) else bool(pool)


def _cluster(g: _G) -> AssetRecord:
    r, b = g.m.resolve, g.res.body
    data: dict = {"autopilot": {"enabled": g.get("enable_autopilot", default=False)},
                  "legacyAbac": {"enabled": g.get("enable_legacy_abac", default=False)},
                  "shieldedNodes": {"enabled": g.get("enable_shielded_nodes", default=True)},
                  "networkConfig": {"datapathProvider": g.get("datapath_provider",
                                                              default="")}}
    pcc = g.block("private_cluster_config")
    if isinstance(pcc, Unresolved):
        data["privateClusterConfig"] = pcc
    elif isinstance(pcc, Mapping):
        data["privateClusterConfig"] = {
            "enablePrivateNodes": r(pcc.get("enable_private_nodes", False)),
            "enablePrivateEndpoint": r(pcc.get("enable_private_endpoint", False))}
    man = g.block("master_authorized_networks_config")
    if isinstance(man, Unresolved):
        data["masterAuthorizedNetworksConfig"] = man
    elif isinstance(man, Mapping):
        cidrs = I.blocks(man, "cidr_blocks")
        data["masterAuthorizedNetworksConfig"] = {
            "enabled": True,
            "cidrBlocks": cidrs if isinstance(cidrs, Unresolved)
            else [{"cidrBlock": r(c.get("cidr_block"))} for c in cidrs],
            "gcpPublicCidrsAccessEnabled": r(man.get("gcp_public_cidrs_access_enabled", False))}
    ma = g.block("master_auth")
    if isinstance(ma, Unresolved):
        data["masterAuth"] = ma
    elif isinstance(ma, Mapping):
        ccc = I.first_block(ma, "client_certificate_config")
        data["masterAuth"] = {
            "username": r(ma.get("username")),
            "clientCertificateConfig": ccc if isinstance(ccc, Unresolved) else {
                "issueClientCertificate": r((ccc or {}).get("issue_client_certificate",
                                                            False))}}
    wi = _cluster_wi(b, g.m)
    if isinstance(wi, Unresolved):
        data["workloadIdentityConfig"] = wi
    elif wi:
        data["workloadIdentityConfig"] = {"workloadPool": "iac.svc.id.goog"}
    np_ = g.block("network_policy")
    if isinstance(np_, Unresolved):
        data["networkPolicy"] = np_
    elif isinstance(np_, Mapping):
        data["networkPolicy"] = {"enabled": r(np_.get("enabled", False))}
    pools = []
    inline = I.blocks(b, "node_pool")
    if isinstance(inline, Unresolved):
        pools = inline
    else:
        for p in inline:
            pools.append(_pool(p, r(p.get("name")) or "node_pool", wi, g.m))
        if g.get("remove_default_node_pool", default=False) is not True and not inline:
            pools.append(_pool(b, "default-pool", wi, g.m))
    data["nodePools"] = pools
    return _rec(g.res, "container.googleapis.com/Cluster", data, name=g.get("name"))


def _linked_cluster(pool: I.TfResource, m: I.TfModule) -> Optional[I.TfResource]:
    for c in m.of_type("google_container_cluster"):
        if m.links(pool, ("cluster",), c) == "yes":
            return c
    return None


# ── the module ───────────────────────────────────────────────────────────────
def evaluate_terraform(m: I.TfModule, sink: I.Sink) -> None:
    for res in m.of_type("google_storage_bucket"):
        _report(sink, "buckets", _bucket(_G(res, m)), res)

    for res in m.resources:
        fam = IAM_FAMILIES.get(res.type)
        if fam is None:
            continue
        g = _G(res, m)
        bindings = _iam_bindings(g)
        _report(sink, fam, _rec(res, res.type, {}, iam={"bindings": bindings}), res)

    for res in m.of_type("google_bigquery_dataset"):
        _report(sink, "bq_datasets", _dataset_access(_G(res, m)), res)
    for res in m.of_type("google_bigquery_dataset_iam_member", "google_bigquery_dataset_access"):
        g = _G(res, m)
        entry = {"role": g.get("role"), "iamMember": g.get("member", "iam_member"),
                 "specialGroup": g.get("special_group")}
        _report(sink, "bq_datasets", _rec(res, "bigquery.googleapis.com/Dataset",
                                          {"access": [entry]}), res)
    for res in m.of_type("google_bigquery_dataset_iam_binding"):
        g = _G(res, m)
        members = g.get("members", default=[])
        access = members if isinstance(members, Unresolved) else [
            {"role": g.get("role"), "iamMember": mb} for mb in members]
        _report(sink, "bq_datasets", _rec(res, "bigquery.googleapis.com/Dataset",
                                          {"access": access}), res)

    project = _project_metadata(m)
    for res in m.of_type("google_compute_instance"):
        _report(sink, "instances", _instance(_G(res, m)), res, project=project)
    for res in m.of_type("google_compute_firewall"):
        _report(sink, "firewalls", _firewall(_G(res, m)), res)
    for res in m.of_type("google_sql_database_instance"):
        _report(sink, "sql_instances", _sql(_G(res, m)), res)

    for res in m.of_type("google_container_cluster"):
        rec = _cluster(_G(res, m))
        _report(sink, "gke_clusters", rec, res)
        pools = rec.data.get("nodePools")
        if isinstance(pools, Unresolved) or pools:
            _report(sink, "gke_pools", rec, res)
    for res in m.of_type("google_container_node_pool"):
        cluster = _linked_cluster(res, m)
        wi = _cluster_wi(cluster.body, m) if cluster is not None else None
        pool = _pool(res.body, m.resolve(res.body.get("name")) or res.name, wi, m)
        rec = _rec(res, "container.googleapis.com/Cluster",
                   {"autopilot": {"enabled": False}, "nodePools": [pool]})
        _report(sink, "gke_pools", rec, res)

    for res in m.of_type("google_kms_crypto_key"):
        g = _G(res, m)
        _report(sink, "kms_keys", _rec(res, "cloudkms.googleapis.com/CryptoKey", {
            "purpose": g.get("purpose", default="ENCRYPT_DECRYPT"),
            "rotationPeriod": g.get("rotation_period")}, name=g.get("name")), res)
