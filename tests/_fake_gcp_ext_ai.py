"""Fixture rows for AI-SPM depth on GCP (AccuKnox parity P5.1, ``engine/gcp_checks_ai``
GCP-AI-01..20 and the AI blast radius GCP-AI-21/22 in ``engine/gcp_graph``).

``HARDENED`` carries a configured row and ``EXPOSED`` a misconfigured row for every check the
slice added, so the exposed estate shows each one a PASS and a FAIL:

* Workbench instances in the v2 API's shape (``gceSetup``), the shape Cloud Asset Inventory
  documents for ``notebooks.googleapis.com/Instance``: one hardened, one open (public
  address, default compute account, no Shielded VM, Google-managed disks, root and terminal
  and downloads on, no upgrade schedule or idle shutdown);
* Vertex AI endpoints: a private endpoint whose model runs as a dedicated account that holds
  nothing; a public endpoint whose model runs as the default compute account (editor on the
  organization in the base estate, so it reaches an administrator and classified data); an
  endpoint whose model runs as the project's owner account; one whose model names no
  account at all (a Google-managed agent: not established, never clean);
* Vector Search index endpoints and indexes, and the feature stores: one configured and one
  not of each. Configuration only: no vector or feature value is in any of them.

Loaded by ``tests/_fake_gcp._extensions``; nothing here edits the base estate.
"""
from __future__ import annotations

import os
import sys
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402

KMS = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
REGION = "us-central1"
CLOUD_PLATFORM = "https://www.googleapis.com/auth/cloud-platform"
MODEL_SA = "model-sa@acme-prod.iam.gserviceaccount.com"       # dedicated, holds nothing
NOTEBOOK_SA = "workbench-sa@acme-prod.iam.gserviceaccount.com"  # dedicated, holds nothing


def _ai(kind: str, name: str, data: dict, *, project: str = F.PROJECT) -> dict:
    collection = data["name"].split("/")[-2]
    return F.asset(f"aiplatform.googleapis.com/{kind}",
                   f"//aiplatform.googleapis.com/projects/{project}/locations/{REGION}/"
                   f"{collection}/{name}", data, project=project)


def workbench_v2(name: str, *, hardened: bool = True, sa: Optional[str] = NOTEBOOK_SA) -> dict:
    """A Workbench instance as the notebooks v2 API returns it: the VM under ``gceSetup``."""
    gce = {"machineType": "e2-standard-4", "disablePublicIp": hardened,
           "networkInterfaces": [{"network": f"projects/{F.PROJECT_ID}/global/networks/prod",
                                  "subnet": f"projects/{F.PROJECT_ID}/regions/{REGION}/"
                                            f"subnetworks/prod"}]}
    if sa:
        gce["serviceAccounts"] = [{"email": sa, "scopes": [CLOUD_PLATFORM]}]
    if hardened:
        gce.update(
            shieldedInstanceConfig={"enableSecureBoot": True, "enableVtpm": True,
                                    "enableIntegrityMonitoring": True},
            bootDisk={"diskType": "PD_BALANCED", "diskEncryption": "CMEK", "kmsKey": KMS},
            dataDisks=[{"diskType": "PD_BALANCED", "diskEncryption": "CMEK", "kmsKey": KMS}],
            metadata={"notebook-disable-root": "true", "notebook-disable-terminal": "true",
                      "notebook-disable-downloads": "true", "idle-timeout-seconds": "3600",
                      "notebook-upgrade-schedule": "0 2 * * SUN"})
    else:
        gce.update(
            shieldedInstanceConfig={"enableSecureBoot": False, "enableVtpm": True,
                                    "enableIntegrityMonitoring": True},
            bootDisk={"diskType": "PD_BALANCED", "diskEncryption": "GMEK"},
            metadata={"notebook-disable-root": "false"})
    data = {"name": f"projects/{F.PROJECT_ID}/locations/{REGION}-a/instances/{name}",
            "gceSetup": gce, "state": "ACTIVE"}
    return F.asset("notebooks.googleapis.com/Instance",
                   f"//notebooks.googleapis.com/projects/{F.PROJECT_ID}/locations/{REGION}-a/"
                   f"instances/{name}", data, location=f"{REGION}-a")


def endpoint(name: str, *, private: Optional[str] = None, models=(), kms: Optional[str] = KMS,
             dedicated: bool = False) -> dict:
    """A Vertex AI endpoint. ``private`` is "peering" or "psc"; ``models`` are
    (display name, service account or None)."""
    data = {"name": f"projects/{F.PROJECT}/locations/{REGION}/endpoints/{name}",
            "displayName": name,
            "deployedModels": [dict({"id": str(i + 1), "displayName": label,
                                     "model": f"projects/{F.PROJECT}/locations/{REGION}/models/m{i}"},
                                    **({"serviceAccount": sa} if sa else {}))
                               for i, (label, sa) in enumerate(models)]}
    if private == "peering":
        data["network"] = f"projects/{F.PROJECT}/global/networks/prod"
    elif private == "psc":
        data["privateServiceConnectConfig"] = {"enablePrivateServiceConnect": True,
                                               "projectAllowlist": [F.PROJECT_ID]}
    if dedicated:
        data["dedicatedEndpointEnabled"] = True
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return _ai("Endpoint", name, data)


def agent_engine(name: str, *, sa: Optional[str] = None, identity: Optional[str] = None,
                 framework: str = "google-adk", kms: Optional[str] = None,
                 env: Optional[dict] = None, secret_env: Optional[dict] = None,
                 effective_identity: Optional[str] = None) -> dict:
    """A Vertex AI Agent Engine agent (aiplatform v1 ReasoningEngine). ``sa`` is
    ``spec.serviceAccount``; ``identity`` is ``spec.identityType``; ``kms`` is
    ``encryptionSpec.kmsKeyName``; ``env`` / ``secret_env`` are the deployment spec's
    ``env`` ({name: value}) and ``secretEnv`` ({name: secret})."""
    spec = {"agentFramework": framework}
    if sa:
        spec["serviceAccount"] = sa
    if identity:
        spec["identityType"] = identity
    if effective_identity:
        spec["effectiveIdentity"] = effective_identity
    if env or secret_env:
        spec["deploymentSpec"] = {
            **({"env": [{"name": k, "value": v} for k, v in env.items()]} if env else {}),
            **({"secretEnv": [{"name": k, "secretRef": {"secret": v, "version": "latest"}}
                              for k, v in secret_env.items()]} if secret_env else {})}
    data = {"name": f"projects/{F.PROJECT}/locations/{REGION}/reasoningEngines/{name}",
            "displayName": name, "spec": spec}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return _ai("ReasoningEngine", name, data)


def dialogflow_agent(name: str, *, cloud_logging: bool = False, interaction: bool = False,
                     security: Optional[str] = None, consent: bool = False) -> dict:
    """A Dialogflow CX agent (dialogflow v3 Agent): its logging settings, and the
    SecuritySettings it names. A false flag is omitted, as proto3 JSON writes it."""
    path = f"projects/{F.PROJECT}/locations/global/agents/{name}"
    data = {"name": path, "displayName": name, "defaultLanguageCode": "en",
            "timeZone": "Europe/London"}
    logging = {k: True for k, on in (("enableStackdriverLogging", cloud_logging),
                                     ("enableInteractionLogging", interaction),
                                     ("enableConsentBasedRedaction", consent)) if on}
    if logging:
        data["advancedSettings"] = {"loggingSettings": logging}
    if security:
        data["securitySettings"] = (f"projects/{F.PROJECT}/locations/global/"
                                    f"securitySettings/{security}")
    return F.asset("dialogflow.googleapis.com/Agent", f"//dialogflow.googleapis.com/{path}",
                   data, location="global")


def index_endpoint(name: str, *, public: Optional[bool] = False, network: bool = True) -> dict:
    data = {"name": f"projects/{F.PROJECT}/locations/{REGION}/indexEndpoints/{name}",
            "displayName": name}
    if public is not None:
        data["publicEndpointEnabled"] = public
    if public:
        data["publicEndpointDomainName"] = f"{name}.{REGION}-{F.PROJECT}.vdb.vertexai.goog"
    elif network:
        data["network"] = f"projects/{F.PROJECT}/global/networks/prod"
    return _ai("IndexEndpoint", name, data)


def index(name: str, *, kms: Optional[str] = KMS) -> dict:
    data = {"name": f"projects/{F.PROJECT}/locations/{REGION}/indexes/{name}",
            "displayName": name, "indexUpdateMethod": "STREAM_UPDATE"}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return _ai("Index", name, data)


def feature_store(name: str, *, online: bool = False, kms: Optional[str] = KMS) -> dict:
    kind = "FeatureOnlineStore" if online else "Featurestore"
    data = {"name": f"projects/{F.PROJECT}/locations/{REGION}/"
                    f"{'featureOnlineStores' if online else 'featurestores'}/{name}",
            "state": "STABLE"}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return _ai(kind, name, data)


HARDENED: Dict[str, List[dict]] = {
    "notebook_instances": [workbench_v2("wb-locked")],
    "vertex_endpoints": [endpoint("ranker", private="peering",
                                  models=(("ranker-v1", MODEL_SA),)),
                         endpoint("embedder", private="psc", models=())],
    "vertex_index_endpoints": [index_endpoint("ix-private")],
    "vertex_indexes": [index("docs-index")],
    "vertex_feature_stores": [feature_store("profiles"),
                              feature_store("serving", online=True)],
    "vertex_agent_engines": [agent_engine("support-agent", sa=MODEL_SA, kms=KMS,
                                          env={"LOG_LEVEL": "info"},
                                          secret_env={"CRM_API_KEY": "crm-api-key"})],
    "dialogflow_agents": [dialogflow_agent("help-desk", cloud_logging=True,
                                           security="redact-pii")],
}

EXPOSED: Dict[str, List[dict]] = {
    "notebook_instances": [workbench_v2("wb-open", hardened=False, sa=None)],
    "vertex_endpoints": [
        # the default compute account: editor on the organization in the base estate
        endpoint("chat-public", models=(("chat-v1", F.DEFAULT_SA),), kms=None, dedicated=True),
        # the project's owner account (the graph extension's #1 account)
        endpoint("agent-admin", private="psc", models=(("agent-v1", XG.ADMIN_SA),)),
        # no account named: a Google-managed service agent, not decided
        endpoint("legacy-serving", private="peering", models=(("legacy-v1", None),))],
    "vertex_index_endpoints": [index_endpoint("ix-public", public=True)],
    "vertex_indexes": [index("legacy-index", kms=None)],
    "vertex_feature_stores": [feature_store("legacy-profiles", kms=None)],
    "vertex_agent_engines": [
        # runs as the project's owner account: it can make itself an administrator; no
        # customer key, and a literal credential in a secret-named variable
        agent_engine("ops-agent", sa=XG.ADMIN_SA,
                     env={"TICKETS_API_KEY": "tk-live-0f3a9c2e7b1d"}),
        # names no account: the Reasoning Engine Service Agent, not decided
        agent_engine("draft-agent", framework="langgraph")],
    # conversations go to Cloud Logging and interaction logging with no security settings
    "dialogflow_agents": [dialogflow_agent("open-desk", cloud_logging=True, interaction=True)],
}
