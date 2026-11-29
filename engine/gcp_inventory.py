"""Google Cloud inventory: what one scan reads from Cloud Asset Inventory, and how the
answer becomes the records the GCP checks judge (docs/MULTICLOUD_ROADMAP.md §6.2, Phase 2).

Cloud Asset Inventory (CAI) is Google's Resource Graph: one API, one permission family,
every project under an organization, folder or project, in pages. This module owns WHAT
is asked (``FAMILIES``) and how the answers become ``AssetRecord``s; it never speaks to the
network. The source is injected (``AssetSource``), so the whole module runs offline against
``tests/_fake_gcp.py`` and the hub passes ``providers/gcp_client.AssetSource``.

THE INVARIANTS, shared with ``engine/azure_inventory``:

* **Every page is read.** A listing is followed to its last page or recorded as a gap
  that names how far it got. A page the collector stopped at is a gap, never a partial
  answer presented as the whole.
* **Denied is a gap, never an empty family.** A refused ``ListAssets`` leaves the family
  NOT EVALUATED with the permission that was refused in ``denied``, so the coverage
  ledger can name it. A family that really is empty says so ("No ... in scope").
* **The visible projects are established first.** CAI answers a parent the identity
  cannot read with nothing, not an error; so the project listing is read before anything
  else, and a scope that shows no project is blind (every family a gap) rather than clean.
* **Freshness is recorded, not assumed.** CAI syncs on its own schedule (IAM data may lag
  by hours). ``collected_at`` is stamped so a replayed snapshot judges the same way, and
  every record keeps CAI's ``updateTime``. A check that needs an age is NOT EVALUATED when
  ``collected_at`` is 0.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

from engine import cnapp_ref
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

RESOURCE, IAM_POLICY, ORG_POLICY = "RESOURCE", "IAM_POLICY", "ORG_POLICY"
#: VM Manager's OS inventory (installed and available packages) for a Compute Engine
#: instance. The asset is the instance; the content is the inventory, not the resource.
OS_INVENTORY = "OS_INVENTORY"

#: The permission CAI checks for each content type (cloudasset.assets.*). All four are
#: in roles/cloudasset.viewer, so the onboarding grant is unchanged by any of them.
ACTIONS = {RESOURCE: "cloudasset.assets.listResource",
           IAM_POLICY: "cloudasset.assets.listIamPolicy",
           ORG_POLICY: "cloudasset.assets.listOrgPolicy",
           OS_INVENTORY: "cloudasset.assets.listOSInventories"}

MAX_PAGES = 500
PAGE_SIZE = 1000

PROJECT_TYPE = "cloudresourcemanager.googleapis.com/Project"
RESOURCE_MANAGER_TYPES = ("cloudresourcemanager.googleapis.com/Organization",
                          "cloudresourcemanager.googleapis.com/Folder", PROJECT_TYPE)


@dataclass(frozen=True)
class Family:
    """One CAI listing: the asset types it asks for, under one content type."""
    name: str
    noun: str
    asset_types: Tuple[str, ...]
    content_type: str = RESOURCE

    @property
    def action(self) -> str:
        return ACTIONS[self.content_type]


def _fam(name, noun, *types, content_type=RESOURCE):
    return Family(name, noun, tuple(types), content_type)


#: Everything one scan reads, by family. A check names the family it reads, so a family
#: with a gap takes exactly its checks to NOT EVALUATED and nothing else. The asset-type
#: strings are Cloud Asset Inventory's (cloud.google.com/asset-inventory/docs/supported-asset-types).
FAMILIES: Dict[str, Family] = {f.name: f for f in (
    # ── resource hierarchy and identity ─────────────────────────────────────
    _fam("projects", "projects", PROJECT_TYPE),
    _fam("resource_manager_iam", "IAM policies on the hierarchy", *RESOURCE_MANAGER_TYPES,
         content_type=IAM_POLICY),
    _fam("org_policies", "organization policies", *RESOURCE_MANAGER_TYPES,
         content_type=ORG_POLICY),
    _fam("service_accounts", "service accounts", "iam.googleapis.com/ServiceAccount"),
    _fam("service_account_keys", "service account keys", "iam.googleapis.com/ServiceAccountKey"),
    _fam("service_account_iam", "IAM policies on service accounts",
         "iam.googleapis.com/ServiceAccount", content_type=IAM_POLICY),
    _fam("custom_roles", "custom roles", "iam.googleapis.com/Role"),
    _fam("api_keys", "API keys", "apikeys.googleapis.com/Key"),
    _fam("essential_contacts", "essential contacts", "essentialcontacts.googleapis.com/Contact"),
    _fam("enabled_services", "enabled APIs", "serviceusage.googleapis.com/Service"),
    # ── storage and data ────────────────────────────────────────────────────
    _fam("buckets", "Cloud Storage buckets", "storage.googleapis.com/Bucket"),
    _fam("bucket_iam", "IAM policies on buckets", "storage.googleapis.com/Bucket",
         content_type=IAM_POLICY),
    _fam("sql_instances", "Cloud SQL instances", "sqladmin.googleapis.com/Instance"),
    _fam("bq_datasets", "BigQuery datasets", "bigquery.googleapis.com/Dataset"),
    _fam("bq_tables", "BigQuery tables", "bigquery.googleapis.com/Table"),
    _fam("kms_keys", "KMS keys", "cloudkms.googleapis.com/CryptoKey"),
    _fam("kms_key_iam", "IAM policies on KMS keys", "cloudkms.googleapis.com/CryptoKey",
         content_type=IAM_POLICY),
    _fam("secrets", "Secret Manager secrets", "secretmanager.googleapis.com/Secret"),
    _fam("secret_iam", "IAM policies on secrets", "secretmanager.googleapis.com/Secret",
         content_type=IAM_POLICY),
    _fam("pubsub_topics", "Pub/Sub topics", "pubsub.googleapis.com/Topic"),
    _fam("pubsub_topic_iam", "IAM policies on topics", "pubsub.googleapis.com/Topic",
         content_type=IAM_POLICY),
    _fam("pubsub_subscriptions", "Pub/Sub subscriptions", "pubsub.googleapis.com/Subscription"),
    _fam("spanner_instances", "Spanner instances", "spanner.googleapis.com/Instance"),
    _fam("spanner_databases", "Spanner databases", "spanner.googleapis.com/Database"),
    _fam("bigtable_instances", "Bigtable instances", "bigtableadmin.googleapis.com/Instance"),
    _fam("bigtable_clusters", "Bigtable clusters", "bigtableadmin.googleapis.com/Cluster"),
    _fam("redis_instances", "Memorystore for Redis instances", "redis.googleapis.com/Instance"),
    _fam("filestore_instances", "Filestore instances", "file.googleapis.com/Instance"),
    _fam("dataproc_clusters", "Dataproc clusters", "dataproc.googleapis.com/Cluster"),
    _fam("composer_environments", "Cloud Composer environments",
         "composer.googleapis.com/Environment"),
    _fam("artifact_repos", "Artifact Registry repositories",
         "artifactregistry.googleapis.com/Repository"),
    _fam("artifact_repo_iam", "IAM policies on repositories",
         "artifactregistry.googleapis.com/Repository", content_type=IAM_POLICY),
    # ── compute and network ─────────────────────────────────────────────────
    _fam("compute_projects", "Compute Engine project settings", "compute.googleapis.com/Project"),
    _fam("instances", "Compute Engine instances", "compute.googleapis.com/Instance"),
    _fam("instance_templates", "instance templates", "compute.googleapis.com/InstanceTemplate"),
    _fam("disks", "persistent disks", "compute.googleapis.com/Disk"),
    _fam("snapshots", "disk snapshots", "compute.googleapis.com/Snapshot"),
    _fam("images", "images", "compute.googleapis.com/Image"),
    _fam("image_iam", "IAM policies on images", "compute.googleapis.com/Image",
         content_type=IAM_POLICY),
    _fam("networks", "VPC networks", "compute.googleapis.com/Network"),
    _fam("subnetworks", "subnetworks", "compute.googleapis.com/Subnetwork"),
    _fam("firewalls", "firewall rules", "compute.googleapis.com/Firewall"),
    _fam("firewall_policies", "firewall policies", "compute.googleapis.com/FirewallPolicy"),
    _fam("routers", "Cloud Routers", "compute.googleapis.com/Router"),
    _fam("addresses", "external addresses", "compute.googleapis.com/Address",
         "compute.googleapis.com/GlobalAddress"),
    _fam("forwarding_rules", "forwarding rules", "compute.googleapis.com/ForwardingRule",
         "compute.googleapis.com/GlobalForwardingRule"),
    _fam("backend_services", "backend services", "compute.googleapis.com/BackendService"),
    _fam("url_maps", "URL maps", "compute.googleapis.com/UrlMap"),
    _fam("target_https_proxies", "HTTPS proxies", "compute.googleapis.com/TargetHttpsProxy"),
    _fam("target_ssl_proxies", "SSL proxies", "compute.googleapis.com/TargetSslProxy"),
    _fam("ssl_policies", "SSL policies", "compute.googleapis.com/SslPolicy"),
    _fam("security_policies", "Cloud Armor policies", "compute.googleapis.com/SecurityPolicy"),
    _fam("dns_zones", "Cloud DNS zones", "dns.googleapis.com/ManagedZone"),
    _fam("dns_policies", "Cloud DNS policies", "dns.googleapis.com/Policy"),
    # Attack surface feature 6 (engine/gcp_dns): the record sets of every zone, which the
    # outward view reads for the public zones only. Same cloudasset.viewer grant.
    _fam("dns_record_sets", "Cloud DNS record sets", "dns.googleapis.com/ResourceRecordSet"),
    # ── containers and serverless ───────────────────────────────────────────
    _fam("gke_clusters", "GKE clusters", "container.googleapis.com/Cluster"),
    _fam("gke_nodepools", "GKE node pools", "container.googleapis.com/NodePool"),
    _fam("functions", "Cloud Functions", "cloudfunctions.googleapis.com/CloudFunction",
         "cloudfunctions.googleapis.com/Function"),
    _fam("function_iam", "IAM policies on functions",
         "cloudfunctions.googleapis.com/CloudFunction", "cloudfunctions.googleapis.com/Function",
         content_type=IAM_POLICY),
    _fam("run_services", "Cloud Run services", "run.googleapis.com/Service"),
    _fam("run_service_iam", "IAM policies on Cloud Run services", "run.googleapis.com/Service",
         content_type=IAM_POLICY),
    _fam("appengine", "App Engine", "appengine.googleapis.com/Application",
         "appengine.googleapis.com/Service", "appengine.googleapis.com/Version"),
    _fam("cloudbuild_triggers", "Cloud Build triggers", "cloudbuild.googleapis.com/BuildTrigger"),
    # API Gateway (parity plan P6.1, engine/gcp_apis): the gateway and the host it serves.
    _fam("api_gateways", "API Gateway gateways", "apigateway.googleapis.com/Gateway"),
    # ── observability ───────────────────────────────────────────────────────
    _fam("log_sinks", "log sinks", "logging.googleapis.com/LogSink"),
    _fam("log_metrics", "log-based metrics", "logging.googleapis.com/LogMetric"),
    _fam("log_buckets", "log buckets", "logging.googleapis.com/LogBucket"),
    _fam("alert_policies", "alert policies", "monitoring.googleapis.com/AlertPolicy"),
    # ── AI ──────────────────────────────────────────────────────────────────
    _fam("notebook_instances", "Workbench instances", "notebooks.googleapis.com/Instance",
         "notebooks.googleapis.com/Runtime"),
    _fam("vertex_endpoints", "Vertex AI endpoints", "aiplatform.googleapis.com/Endpoint"),
    _fam("vertex_models", "Vertex AI models", "aiplatform.googleapis.com/Model"),
    _fam("vertex_datasets", "Vertex AI datasets", "aiplatform.googleapis.com/Dataset"),
    _fam("vertex_notebook_templates", "Vertex AI notebook runtime templates",
         "aiplatform.googleapis.com/NotebookRuntimeTemplate"),
    # AI-SPM depth (AccuKnox parity P5.1): Vector Search (the index endpoints that serve
    # nearest-neighbour queries, and the indexes holding the vectors) and the feature
    # stores. Configuration only: no vector, feature value or query is ever read (D8).
    _fam("vertex_index_endpoints", "Vector Search index endpoints",
         "aiplatform.googleapis.com/IndexEndpoint"),
    _fam("vertex_indexes", "Vector Search indexes", "aiplatform.googleapis.com/Index"),
    _fam("vertex_feature_stores", "Vertex AI feature stores",
         "aiplatform.googleapis.com/Featurestore",
         "aiplatform.googleapis.com/FeatureOnlineStore"),
    # Agents (the AI inventory). A Vertex AI Agent Engine agent is a ReasoningEngine, whose
    # spec names the service account its code runs as (engine/gcp_graph, GCP-AI-21/22). A
    # Dialogflow CX agent is listed as an asset. Their definitions only: no session, memory
    # or conversation is read (D2).
    _fam("vertex_agent_engines", "Vertex AI Agent Engine agents",
         "aiplatform.googleapis.com/ReasoningEngine"),
    _fam("dialogflow_agents", "Dialogflow CX agents", "dialogflow.googleapis.com/Agent"),
    # OS vulnerabilities on Compute Engine, agentless, from VM Manager (engine/gcp_osvuln):
    # Google's own per-instance CVE verdicts, and the installed-package inventory for
    # MonitorCloud's own OSV match. Both need the OS Config agent on the VM; an instance
    # without either is reported as NOT covered, never as clean.
    _fam("vulnerability_reports", "VM Manager vulnerability reports",
         "osconfig.googleapis.com/VulnerabilityReport"),
    _fam("instance_os_inventory", "VM Manager OS inventories", "compute.googleapis.com/Instance",
         content_type=OS_INVENTORY),
    # Workload identity federation providers (engine/gcp_graph, path #5): a provider that
    # trusts a shared public issuer with no attribute condition is an entry of its own.
    _fam("wif_providers", "workload identity pool providers",
         "iam.googleapis.com/WorkloadIdentityPoolProvider"),
    # VPC Service Controls (engine/gcp_checks_governance, engine/gcp_graph): the perimeters
    # as RESOURCE content, which the same cloudasset.viewer grant lists.
    _fam("access_policies", "access policies", "accesscontextmanager.googleapis.com/AccessPolicy"),
    _fam("access_levels", "access levels", "accesscontextmanager.googleapis.com/AccessLevel"),
    _fam("service_perimeters", "VPC Service Controls perimeters",
         "accesscontextmanager.googleapis.com/ServicePerimeter"),
)}


class AssetSource(Protocol):
    """What the collector needs from Cloud Asset Inventory: one page of ``ListAssets``.
    Raises ``ReadDenied`` (with the cloudasset permission as ``action``), ``ReadThrottled``
    or ``ReadUnavailable``; never returns a partial page as if it were complete."""

    def list_assets(self, parent: str, content_type: str, asset_types: Sequence[str],
                    page_token: Optional[str] = None) -> Page: ...


def parent_of(scope_uid: str) -> str:
    """The CAI parent for a scope: ``organizations/N``, ``folders/N`` or ``projects/ID``."""
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "gcp":
        raise ValueError(f"{scope_uid} is not a GCP scope")
    return {"org": "organizations", "folder": "folders", "project": "projects"}[ref.kind] \
        + "/" + ref.native_id


@dataclass
class Snapshot:
    """Everything one collection saw. JSON-able, so a recorded snapshot can be replayed
    through the checks offline."""
    scope_uid: str
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    #: family name -> why its answer is incomplete. A family here is NOT EVALUATED.
    gaps: Dict[str, str] = field(default_factory=dict)
    #: family name -> the cloudasset permission that was refused, for the coverage ledger.
    denied: Dict[str, str] = field(default_factory=dict)
    #: project numbers visible under the scope, from the project listing.
    projects: List[str] = field(default_factory=list)
    #: project number -> project id, from the same listing.
    project_ids: Dict[str, str] = field(default_factory=dict)
    #: project number -> its ancestors, nearest first (``folders/N``, ``organizations/N``).
    ancestors: Dict[str, List[str]] = field(default_factory=dict)
    caveats: List[str] = field(default_factory=list)
    calls: int = 0
    #: When the collection ran (epoch seconds). 0 means unknown: an age check is then NOT
    #: EVALUATED rather than judged against today.
    collected_at: float = 0.0
    #: The declared API reads beyond CAI (``engine/gcp_reads``): read name -> one row per
    #: target, ``{"target", "item" | "items"}`` or ``{"target", "gap"}``. A read absent
    #: here did not run; a read in ``gaps`` ran and answered for no target.
    reads: Dict[str, List[dict]] = field(default_factory=dict)
    #: read name -> how many of its targets could not be read (the rest were).
    partial: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"scope_uid": self.scope_uid, "rows": self.rows, "gaps": self.gaps,
                "denied": self.denied, "projects": self.projects,
                "project_ids": self.project_ids, "ancestors": self.ancestors,
                "caveats": self.caveats, "calls": self.calls,
                "collected_at": self.collected_at, "reads": self.reads, "partial": self.partial}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Snapshot":
        return cls(scope_uid=d["scope_uid"], rows={k: list(v) for k, v in d["rows"].items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   projects=list(d.get("projects", [])),
                   project_ids=dict(d.get("project_ids", {})),
                   ancestors={k: list(v) for k, v in d.get("ancestors", {}).items()},
                   caveats=list(d.get("caveats", [])), calls=int(d.get("calls", 0)),
                   collected_at=float(d.get("collected_at", 0.0)),
                   reads={k: list(v) for k, v in d.get("reads", {}).items()},
                   partial=dict(d.get("partial", {})))


def _read_all(source: AssetSource, parent: str, fam: Family, snap: Snapshot,
              max_pages: int) -> Tuple[List[dict], Optional[str]]:
    """Every row of one family, following the page token to the end. Returns the rows
    and the reason they are incomplete (None when they are complete)."""
    rows, token = [], None
    for _ in range(max_pages):
        page = source.list_assets(parent, fam.content_type, fam.asset_types, token)
        snap.calls += 1
        rows += page.rows
        if page.truncated:
            return rows, "Cloud Asset Inventory truncated the answer"
        token = page.next_token
        if not token:
            return rows, None
    return rows, f"still paging after {max_pages} pages; the rest was not read"


def _project_number(asset: Mapping) -> str:
    """The project an asset belongs to, as its number, from ``ancestors`` (always present
    in a CAI asset) or the resource's own data for a Project asset."""
    for a in asset.get("ancestors") or ():
        if str(a).startswith("projects/"):
            return str(a).split("/", 1)[1]
    data = (asset.get("resource") or {}).get("data") or {}
    return str(data.get("projectNumber") or "")


def collect(source: AssetSource, scope_uid: str, *, max_pages: int = MAX_PAGES,
            clock: Callable[[], float] = time.time) -> Snapshot:
    """Run every family in ``FAMILIES`` against ``source`` for ``scope_uid``."""
    parent = parent_of(scope_uid)
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    snap = Snapshot(scope_uid=scope_uid, collected_at=float(clock()))

    projects_fam = FAMILIES["projects"]
    try:
        rows, why = _read_all(source, parent, projects_fam, snap, max_pages)
    except ReadDenied as e:
        rows, why = [], "the identity may not list projects"
        snap.denied["projects"] = getattr(e, "action", "") or projects_fam.action
    except ReadThrottled as e:
        rows, why = [], f"listing projects was throttled ({e})"
    except ReadUnavailable as e:
        rows, why = [], f"Cloud Asset Inventory cannot list projects here ({e})"
    for r in rows:
        data = (r.get("resource") or {}).get("data") or {}
        number = str(data.get("projectNumber") or _project_number(r) or "")
        if not number:
            continue
        snap.projects.append(number)
        snap.project_ids[number] = str(data.get("projectId") or "")
        snap.ancestors[number] = [str(a) for a in (r.get("ancestors") or ())
                                  if not str(a).startswith("projects/")]
    snap.projects = sorted(set(snap.projects))

    blind = None
    if why:
        blind = f"the visible projects could not be established: {why}"
    elif ref.kind == "project" and not snap.projects:
        blind = (f"project {ref.native_id} is not visible to this identity, and Cloud Asset "
                 f"Inventory returns nothing (not an error) for a parent it cannot read")
    elif ref.kind != "project" and not snap.projects:
        blind = (f"no project is visible under {scope_uid}: either none exists or the "
                 f"identity holds no cloudasset.viewer there, and Cloud Asset Inventory "
                 f"answers both with nothing rather than an error")
    elif ref.kind != "project":
        snap.caveats.append(
            f"covers the {len(snap.projects)} project(s) this identity can see under "
            f"{scope_uid}; one it cannot read is invisible to Cloud Asset Inventory")

    snap.rows["projects"] = rows
    if blind:
        snap.gaps["projects"] = blind
    for name, fam in FAMILIES.items():
        if name == "projects":
            continue
        if blind:
            snap.rows[name], snap.gaps[name] = [], blind
            continue
        try:
            rows, why = _read_all(source, parent, fam, snap, max_pages)
        except ReadDenied as e:
            rows, why = [], f"Cloud Asset Inventory refused the listing ({e})"
            snap.denied[name] = getattr(e, "action", "") or fam.action
        except ReadThrottled as e:
            rows, why = [], f"Cloud Asset Inventory throttled the listing after retries ({e})"
        except ReadUnavailable as e:
            rows, why = [], f"Cloud Asset Inventory cannot answer this listing here ({e})"
        snap.rows[name] = rows
        if why:
            snap.gaps[name] = why
    return snap


@dataclass(frozen=True)
class AssetRecord:
    """One GCP asset, as the checks see it. ``data`` is the resource's own JSON (CAI's
    ``resource.data``) for a RESOURCE family, ``iam`` the policy for an IAM_POLICY family,
    ``org_policy`` the set policies for an ORG_POLICY family."""
    id: str                         # CAI asset name, //service/...
    name: str                       # last path segment
    asset_type: str
    project: str                    # project number ("" for an org or folder asset)
    scope_uid: str                  # gcp.project.<number>, or the org/folder scope
    location: str
    data: Mapping
    iam: Mapping
    org_policy: Tuple[Mapping, ...] = ()
    ancestors: Tuple[str, ...] = ()
    update_time: str = ""
    #: VM Manager's inventory for an OS_INVENTORY family (CAI's ``osInventory``).
    os_inventory: Mapping = field(default_factory=dict)

    @property
    def project_id(self) -> str:
        return str(self.data.get("projectId") or "") if self.asset_type == PROJECT_TYPE else ""


def _record(r: Mapping) -> AssetRecord:
    res = r.get("resource") or {}
    aid = str(r.get("name") or "")
    project = _project_number(r)
    if project:
        scope = f"gcp.project.{project}"
    elif aid.startswith("//cloudresourcemanager.googleapis.com/folders/"):
        scope = "gcp.folder." + aid.rsplit("/", 1)[1]
    elif aid.startswith("//cloudresourcemanager.googleapis.com/organizations/"):
        scope = "gcp.org." + aid.rsplit("/", 1)[1]
    else:
        scope = ""
    return AssetRecord(
        id=aid, name=aid.rstrip("/").rsplit("/", 1)[-1] if aid else "",
        asset_type=str(r.get("assetType") or ""), project=project, scope_uid=scope,
        location=str(res.get("location") or ""), data=res.get("data") or {},
        iam=r.get("iamPolicy") or {}, org_policy=tuple(r.get("orgPolicy") or ()),
        ancestors=tuple(str(a) for a in (r.get("ancestors") or ())),
        update_time=str(r.get("updateTime") or ""),
        os_inventory=r.get("osInventory") or {})


def normalize(snap: Snapshot) -> Dict[str, List[AssetRecord]]:
    """family name -> its records, in Cloud Asset Inventory's order."""
    return {name: [_record(r) for r in rows] for name, rows in snap.rows.items()}


def by_project(records: Sequence[AssetRecord]) -> Dict[str, List[AssetRecord]]:
    """Records grouped by project number, for the checks that judge a project as a whole
    (a log metric AND its alert, an audit config, an enabled API)."""
    out: Dict[str, List[AssetRecord]] = {}
    for rec in records:
        out.setdefault(rec.project, []).append(rec)
    return out


def bindings(iam: Mapping) -> List[Tuple[str, str, Optional[Mapping]]]:
    """(role, member, condition) for every binding in an IAM policy."""
    out = []
    for b in iam.get("bindings") or ():
        for m in b.get("members") or ():
            out.append((str(b.get("role") or ""), str(m), b.get("condition")))
    return out


PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
