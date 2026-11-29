"""Google's API discovery documents, condensed, as the oracle for the GCP checks' field reads.

Every GCP check reads fields off a Cloud Asset Inventory record whose ``resource.data`` is
the service's own REST resource body. The fixtures the checks are proven against were
written by the same hand as the checks, so a misspelt or misplaced field (``ip_addresses``
for ``ipAddresses``, an instance setting that in fact lives on the project) passes every
test and reads as always-WARN or always-PASS on every real estate. The AWS engine has the
same guard in ``tests/test_aws_api_contract.py``, against botocore's models; this is the
GCP twin, against Google's discovery documents.

* ``ASSET_SCHEMAS`` names, for every asset type the inventory reads, the discovery schema
  its ``resource.data`` follows. Where Cloud Asset Inventory's documentation leaves the
  API version open, several candidates are listed and a path is accepted by any of them;
  the live validator settles the version from the record's own ``resource.version``.
* ``tests/gcp_discovery/<api>.<version>.json`` are the vendored field trees, pruned to the
  schemas reachable from the roots above. ``python tests/_gcp_discovery_refresh.py``
  re-fetches them (the only time anything here touches the network; NETWORK.md lists it as
  a developer-host ingress beside the vulnerability-feed bundle).
* ``resolve`` walks a recorded path (``settings.ipConfiguration.ipv4Enabled``,
  ``bindings[].members[]``) through a tree and says whether the schema holds it.
"""
from __future__ import annotations

import json
import os
from typing import Dict, Mapping, Optional, Sequence, Tuple

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gcp_discovery")

#: (api, version, schema). The FIRST candidate is the one Cloud Asset Inventory documents
#: or shows in its exports; later ones are versions a record could legitimately carry.
Candidate = Tuple[str, str, str]

_CRM_V1 = ("cloudresourcemanager", "v1")
_CRM_V3 = ("cloudresourcemanager", "v3")

ASSET_SCHEMAS: Dict[str, Tuple[Candidate, ...]] = {
    # Resource Manager. CAI exports carry the hierarchy in the LEGACY shapes (v1 Project
    # with lifecycleState and parent{type,id}; v2 Folder; v1 Organization). v3 is listed
    # because the documentation links to it, and the live validator decides.
    "cloudresourcemanager.googleapis.com/Organization": ((*_CRM_V1, "Organization"), (*_CRM_V3, "Organization")),
    "cloudresourcemanager.googleapis.com/Folder": (("cloudresourcemanager", "v2", "Folder"), (*_CRM_V3, "Folder")),
    "cloudresourcemanager.googleapis.com/Project": ((*_CRM_V1, "Project"), (*_CRM_V3, "Project")),
    # IAM
    "iam.googleapis.com/ServiceAccount": (("iam", "v1", "ServiceAccount"),),
    "iam.googleapis.com/ServiceAccountKey": (("iam", "v1", "ServiceAccountKey"),),
    "iam.googleapis.com/Role": (("iam", "v1", "Role"),),
    "iam.googleapis.com/WorkloadIdentityPoolProvider": (("iam", "v1", "WorkloadIdentityPoolProvider"),),
    "apikeys.googleapis.com/Key": (("apikeys", "v2", "V2Key"),),
    "essentialcontacts.googleapis.com/Contact": (("essentialcontacts", "v1", "GoogleCloudEssentialcontactsV1Contact"),),
    "serviceusage.googleapis.com/Service": (("serviceusage", "v1", "GoogleApiServiceusageV1Service"),),
    # Storage and data
    "storage.googleapis.com/Bucket": (("storage", "v1", "Bucket"),),
    "sqladmin.googleapis.com/Instance": (("sqladmin", "v1beta4", "DatabaseInstance"), ("sqladmin", "v1", "DatabaseInstance")),
    "bigquery.googleapis.com/Dataset": (("bigquery", "v2", "Dataset"),),
    "bigquery.googleapis.com/Table": (("bigquery", "v2", "Table"),),
    "cloudkms.googleapis.com/CryptoKey": (("cloudkms", "v1", "CryptoKey"),),
    "secretmanager.googleapis.com/Secret": (("secretmanager", "v1", "Secret"),),
    "pubsub.googleapis.com/Topic": (("pubsub", "v1", "Topic"),),
    "pubsub.googleapis.com/Subscription": (("pubsub", "v1", "Subscription"),),
    "spanner.googleapis.com/Instance": (("spanner", "v1", "Instance"),),
    "spanner.googleapis.com/Database": (("spanner", "v1", "Database"),),
    "bigtableadmin.googleapis.com/Instance": (("bigtableadmin", "v2", "Instance"),),
    "bigtableadmin.googleapis.com/Cluster": (("bigtableadmin", "v2", "Cluster"),),
    "redis.googleapis.com/Instance": (("redis", "v1", "Instance"),),
    "file.googleapis.com/Instance": (("file", "v1", "Instance"),),
    "dataproc.googleapis.com/Cluster": (("dataproc", "v1", "Cluster"),),
    "composer.googleapis.com/Environment": (("composer", "v1", "Environment"),),
    "artifactregistry.googleapis.com/Repository": (("artifactregistry", "v1", "Repository"),),
    # Compute
    "compute.googleapis.com/Project": (("compute", "v1", "Project"),),
    "compute.googleapis.com/Instance": (("compute", "v1", "Instance"),),
    "compute.googleapis.com/InstanceTemplate": (("compute", "v1", "InstanceTemplate"),),
    "compute.googleapis.com/Disk": (("compute", "v1", "Disk"),),
    "compute.googleapis.com/Snapshot": (("compute", "v1", "Snapshot"),),
    "compute.googleapis.com/Image": (("compute", "v1", "Image"),),
    "compute.googleapis.com/Network": (("compute", "v1", "Network"),),
    "compute.googleapis.com/Subnetwork": (("compute", "v1", "Subnetwork"),),
    "compute.googleapis.com/Firewall": (("compute", "v1", "Firewall"),),
    "compute.googleapis.com/FirewallPolicy": (("compute", "v1", "FirewallPolicy"),),
    "compute.googleapis.com/Router": (("compute", "v1", "Router"),),
    "compute.googleapis.com/Address": (("compute", "v1", "Address"),),
    "compute.googleapis.com/GlobalAddress": (("compute", "v1", "Address"),),
    "compute.googleapis.com/ForwardingRule": (("compute", "v1", "ForwardingRule"),),
    "compute.googleapis.com/GlobalForwardingRule": (("compute", "v1", "ForwardingRule"),),
    "compute.googleapis.com/BackendService": (("compute", "v1", "BackendService"),),
    "compute.googleapis.com/UrlMap": (("compute", "v1", "UrlMap"),),
    "compute.googleapis.com/TargetHttpsProxy": (("compute", "v1", "TargetHttpsProxy"),),
    "compute.googleapis.com/TargetSslProxy": (("compute", "v1", "TargetSslProxy"),),
    "compute.googleapis.com/SslPolicy": (("compute", "v1", "SslPolicy"),),
    "compute.googleapis.com/SecurityPolicy": (("compute", "v1", "SecurityPolicy"),),
    "dns.googleapis.com/ManagedZone": (("dns", "v1", "ManagedZone"),),
    "dns.googleapis.com/Policy": (("dns", "v1", "Policy"),),
    "dns.googleapis.com/ResourceRecordSet": (("dns", "v1", "ResourceRecordSet"),),
    # GKE
    "container.googleapis.com/Cluster": (("container", "v1", "Cluster"),),
    "container.googleapis.com/NodePool": (("container", "v1", "NodePool"),),
    # Serverless. Cloud Run's CAI record is the Knative-shaped v1 Service (apiVersion
    # serving.knative.dev/v1), never the v2 Admin API shape: a check that reads
    # template.containers or env[].valueSource reads nothing on every real record.
    "cloudfunctions.googleapis.com/CloudFunction": (("cloudfunctions", "v1", "CloudFunction"),),
    "cloudfunctions.googleapis.com/Function": (("cloudfunctions", "v2", "Function"),),
    "run.googleapis.com/Service": (("run", "v1", "Service"),),
    "appengine.googleapis.com/Application": (("appengine", "v1", "Application"),),
    "appengine.googleapis.com/Service": (("appengine", "v1", "Service"),),
    "appengine.googleapis.com/Version": (("appengine", "v1", "Version"),),
    "cloudbuild.googleapis.com/BuildTrigger": (("cloudbuild", "v1", "BuildTrigger"),),
    # API Gateway (parity plan P6.1, engine/gcp_apis): the gateway is the API's front door.
    "apigateway.googleapis.com/Gateway": (("apigateway", "v1", "ApigatewayGateway"),),
    # Logging and monitoring
    "logging.googleapis.com/LogSink": (("logging", "v2", "LogSink"),),
    "logging.googleapis.com/LogMetric": (("logging", "v2", "LogMetric"),),
    "logging.googleapis.com/LogBucket": (("logging", "v2", "LogBucket"),),
    "monitoring.googleapis.com/AlertPolicy": (("monitoring", "v3", "AlertPolicy"),),
    # AI
    "notebooks.googleapis.com/Instance": (("notebooks", "v1", "Instance"), ("notebooks", "v2", "Instance")),
    "notebooks.googleapis.com/Runtime": (("notebooks", "v1", "Runtime"),),
    "aiplatform.googleapis.com/Endpoint": (("aiplatform", "v1", "GoogleCloudAiplatformV1Endpoint"),),
    "aiplatform.googleapis.com/Model": (("aiplatform", "v1", "GoogleCloudAiplatformV1Model"),),
    "aiplatform.googleapis.com/Dataset": (("aiplatform", "v1", "GoogleCloudAiplatformV1Dataset"),),
    "aiplatform.googleapis.com/NotebookRuntimeTemplate": (("aiplatform", "v1", "GoogleCloudAiplatformV1NotebookRuntimeTemplate"),),
    # AI-SPM depth (P5.1). Cloud Asset Inventory's supported-asset-types page links each to
    # the v1 REST collection (projects.locations.indexEndpoints / indexes / featurestores /
    # featureOnlineStores).
    "aiplatform.googleapis.com/IndexEndpoint": (("aiplatform", "v1", "GoogleCloudAiplatformV1IndexEndpoint"),),
    "aiplatform.googleapis.com/Index": (("aiplatform", "v1", "GoogleCloudAiplatformV1Index"),),
    "aiplatform.googleapis.com/Featurestore": (("aiplatform", "v1", "GoogleCloudAiplatformV1Featurestore"),),
    "aiplatform.googleapis.com/FeatureOnlineStore": (("aiplatform", "v1", "GoogleCloudAiplatformV1FeatureOnlineStore"),),
    # Agents: Agent Engine (a ReasoningEngine) and Dialogflow CX (the asset-types page lists
    # dialogflow.googleapis.com/Agent under the Dialogflow CX API reference: v3 Agent).
    "aiplatform.googleapis.com/ReasoningEngine": (("aiplatform", "v1", "GoogleCloudAiplatformV1ReasoningEngine"),),
    "dialogflow.googleapis.com/Agent": (("dialogflow", "v3", "GoogleCloudDialogflowCxV3Agent"),),
    # VM Manager (OS Config v1): Google's per-instance CVE report.
    "osconfig.googleapis.com/VulnerabilityReport": (("osconfig", "v1", "VulnerabilityReport"),),
    # VPC Service Controls (Access Context Manager v1), read as RESOURCE content.
    "accesscontextmanager.googleapis.com/AccessPolicy": (("accesscontextmanager", "v1", "AccessPolicy"),),
    "accesscontextmanager.googleapis.com/AccessLevel": (("accesscontextmanager", "v1", "AccessLevel"),),
    "accesscontextmanager.googleapis.com/ServicePerimeter": (("accesscontextmanager", "v1", "ServicePerimeter"),),
}

#: The OS_INVENTORY content type is a google.cloud.osconfig.v1.Inventory on the instance.
OS_INVENTORY_SCHEMA: Candidate = ("osconfig", "v1", "Inventory")

#: Documents read by something other than an inventory record: the Security Command
#: Center finding the detection ingest normalises (engine/gcp_cdr), and the resource block
#: of its Pub/Sub envelope (the envelope itself is a Pub/Sub message, not a REST schema;
#: its two keys are allowlisted where the normaliser's reads are checked).
#: (api, version) -> the root schemas it must hold.
EXTRA_DOCUMENTS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("securitycenter", "v1"): ("Finding", "Resource"),
    # The declared API reads of engine/gcp_reads: the effective organization policy, a
    # project's Access Approval settings, and the Workspace directory's users.
    ("orgpolicy", "v2"): ("GoogleCloudOrgpolicyV2Policy",),
    ("accessapproval", "v1"): ("AccessApprovalSettings",),
    ("admin", "directory_v1"): ("User", "Users"),
    # A Dialogflow CX agent's intents, flows, pages and entity types (engine/gcp_reads
    # dialogflow_*), for the parameters' redact flags (GCP-AI-25).
    ("dialogflow", "v3"): ("GoogleCloudDialogflowCxV3ListEntityTypesResponse",
                           "GoogleCloudDialogflowCxV3ListFlowsResponse",
                           "GoogleCloudDialogflowCxV3ListIntentsResponse",
                           "GoogleCloudDialogflowCxV3ListPagesResponse"),
    # The Cloud Audit Logs rule pack (engine/gcp_cdr_rules, P7.1): the LogEntry and the
    # entries.list page around it, the AuditLog its protoPayload is (Service Control v1
    # publishes the google.cloud.audit.AuditLog message as a schema; Logging's own
    # document leaves protoPayload free-form), IAM's AuditData (the policy delta of a
    # SetIamPolicy), the CreateServiceAccountKey request, and the Pub/Sub message and
    # pull response a forwarder may post as they arrived.
    ("logging", "v2"): ("LogEntry", "ListLogEntriesResponse"),
    ("servicecontrol", "v1"): ("AuditLog",),
    ("iam", "v1"): ("AuditData", "CreateServiceAccountKeyRequest"),
    ("pubsub", "v1"): ("PubsubMessage", "PullResponse"),
}

#: The IAM_POLICY content type is a google.iam.v1.Policy; the ORG_POLICY content type is
#: the legacy google.cloud.orgpolicy.v1.Policy. Both are schemas of Resource Manager v1.
IAM_POLICY_SCHEMA: Candidate = (*_CRM_V1, "Policy")
ORG_POLICY_SCHEMA: Candidate = (*_CRM_V1, "OrgPolicy")


def documents() -> Dict[Tuple[str, str], Tuple[str, ...]]:
    """(api, version) -> the root schema names it must hold, over every mapping above."""
    out: Dict[Tuple[str, str], set] = {}
    for cands in ASSET_SCHEMAS.values():
        for api, ver, schema in cands:
            out.setdefault((api, ver), set()).add(schema)
    for api, ver, schema in (IAM_POLICY_SCHEMA, ORG_POLICY_SCHEMA, OS_INVENTORY_SCHEMA):
        out.setdefault((api, ver), set()).add(schema)
    for (api, ver), roots in EXTRA_DOCUMENTS.items():
        out.setdefault((api, ver), set()).update(roots)
    return {k: tuple(sorted(v)) for k, v in sorted(out.items())}


def document_path(api: str, version: str) -> str:
    return os.path.join(DATA_DIR, f"{api}.{version}.json")


_cache: Dict[Tuple[str, str], Optional[dict]] = {}


def load(api: str, version: str) -> Optional[dict]:
    """The vendored field tree, or None when it has not been fetched."""
    key = (api, version)
    if key not in _cache:
        path = document_path(api, version)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                _cache[key] = json.load(fh)
        else:
            _cache[key] = None
    return _cache[key]


# ── path resolution ──────────────────────────────────────────────────────────────────
#
# A recorded path is a tuple of segments: a property name, "[]" for "an element of the
# array here", or "*" for "a value reached by iterating the mapping here" (the key came
# from the data, not from the check, so it is not a claim about the schema).

OK = "ok"                 # every segment is a property the schema declares
UNKNOWN = "unknown"       # a segment names a property the schema does not have
OPAQUE = "opaque"         # the path enters a free-form object or iterates a struct: undecidable
MISMATCH = "mismatch"     # the check treats a scalar as a container, or an array as a struct


def _node_of(schemas: Mapping, spec: Mapping) -> Optional[Mapping]:
    """The schema a spec refers to, or the spec itself when it is inline."""
    ref = spec.get("$ref")
    if ref:
        return schemas.get(ref)
    return spec


def resolve(tree: Mapping, root: str, path: Sequence[str]) -> Tuple[str, str]:
    """Walk ``path`` from the schema ``root`` through ``tree['schemas']``.

    Returns (verdict, detail): detail is the prefix at which the walk stopped, as text,
    so a failure names the first bad segment rather than the whole path."""
    schemas = tree.get("schemas") or {}
    spec: Optional[Mapping] = {"$ref": root}
    walked = []
    for seg in path:
        node = _node_of(schemas, spec) if spec is not None else None
        if node is None:
            return UNKNOWN, ".".join(walked) or root
        ntype = node.get("type")
        if seg == "[]":
            if ntype != "array":
                return MISMATCH, ".".join(walked + [seg])
            spec = node.get("items") or {}
            walked.append(seg)
            continue
        if ntype == "array":
            # a property read off an array without indexing it: the check is wrong
            return MISMATCH, ".".join(walked + [seg])
        if ntype not in (None, "object"):
            return MISMATCH, ".".join(walked + [seg])
        props = node.get("properties")
        extra = node.get("additionalProperties")
        if seg == "*":
            if extra is not None:
                spec = extra
                walked.append(seg)
                continue
            return OPAQUE, ".".join(walked + [seg])
        if props and seg in props:
            spec = props[seg]
            walked.append(seg)
            continue
        if extra is not None:
            # a map: any key is allowed, and the value has the map's value schema
            spec = extra
            walked.append(seg)
            continue
        if not props:
            # a free-form object (type: object with no declared shape, or type: any)
            return OPAQUE, ".".join(walked + [seg])
        return UNKNOWN, ".".join(walked + [seg])
    return OK, ".".join(walked) or root


def resolve_any(cands: Sequence[Candidate], path: Sequence[str]) -> Tuple[str, str]:
    """``resolve`` against each candidate schema; the best verdict wins (OK > OPAQUE >
    UNKNOWN/MISMATCH), and a candidate whose document is not vendored is skipped. With no
    document at all the verdict is UNKNOWN naming the missing document."""
    best: Optional[Tuple[str, str]] = None
    rank = {OK: 0, OPAQUE: 1, UNKNOWN: 2, MISMATCH: 2}
    for api, ver, schema in cands:
        tree = load(api, ver)
        if tree is None:
            continue
        if schema not in (tree.get("schemas") or {}):
            verdict = (UNKNOWN, f"{api}.{ver} has no schema {schema}")
        else:
            verdict = resolve(tree, schema, path)
        if best is None or rank[verdict[0]] < rank[best[0]]:
            best = verdict
        if best[0] == OK:
            break
    if best is None:
        api, ver, _ = cands[0]
        return UNKNOWN, f"no vendored document for {api}.{ver} (run tests/_gcp_discovery_refresh.py)"
    return best


def enum_of(cands: Sequence[Candidate], path: Sequence[str]) -> Optional[Tuple[str, ...]]:
    """The enum values the schema declares at ``path``, if it declares any."""
    for api, ver, schema in cands:
        tree = load(api, ver)
        if tree is None or schema not in (tree.get("schemas") or {}):
            continue
        schemas = tree["schemas"]
        spec: Optional[Mapping] = {"$ref": schema}
        for seg in path:
            node = _node_of(schemas, spec) if spec is not None else None
            if node is None:
                spec = None
                break
            if seg == "[]":
                spec = node.get("items") or {}
            elif seg == "*":
                spec = node.get("additionalProperties")
            else:
                props = node.get("properties") or {}
                spec = props.get(seg, node.get("additionalProperties"))
            if spec is None:
                break
        if spec and spec.get("enum"):
            return tuple(spec["enum"])
    return None
