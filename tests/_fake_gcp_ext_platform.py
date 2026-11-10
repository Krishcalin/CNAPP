"""Fixture rows for the platform check slice (GKE / serverless / logging / AI additions):
``HARDENED`` carries a configured row and ``EXPOSED`` a misconfigured row for every check
the slice added, so the exposed estate shows each one a PASS and a FAIL. Loaded by
``tests/_fake_gcp._extensions``; nothing here edits the base estate.

Every row is a Cloud Asset Inventory asset in the resource's own JSON shape, built on the
``_fake_gcp`` builders and widened with the fields the base builders do not model.
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402

KMS = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
FAR_FUTURE = "2099-01-01T00:00:00Z"      # an exclusion that is active at any collection time
LONG_AGO = "2020-01-01T00:00:00Z"


def _data(a: dict) -> dict:
    return a["resource"]["data"]


# ── GKE ───────────────────────────────────────────────────────────────────────
def gke_platform_cluster(name: str, *, hardened: bool = True, autopilot: bool = False) -> dict:
    """A cluster carrying every field the slice reads, configured or not."""
    a = F.gke_cluster(name, autopilot=autopilot)
    d = _data(a)
    pool = d["nodePools"][0]
    if hardened:
        d["ipAllocationPolicy"] = {"useIpAliases": True, "clusterIpv4Cidr": "10.4.0.0/14"}
        d["privateClusterConfig"]["masterGlobalAccessConfig"] = {"enabled": False}
        pool["config"]["bootDiskKmsKey"] = KMS
        pool["config"]["kubeletConfig"] = {"insecureKubeletReadonlyPortEnabled": False}
        d["nodePools"].append({"name": "sandbox-pool",
                               "config": {"serviceAccount": pool["config"]["serviceAccount"],
                                          "imageType": "COS_CONTAINERD", "bootDiskKmsKey": KMS,
                                          "sandboxConfig": {"type": "GVISOR"},
                                          "shieldedInstanceConfig": {"enableSecureBoot": True,
                                                                     "enableIntegrityMonitoring": True},
                                          "workloadMetadataConfig": {"mode": "GKE_METADATA"},
                                          "kubeletConfig": {"insecureKubeletReadonlyPortEnabled": False},
                                          "metadata": {"disable-legacy-endpoints": "true"}},
                               "management": {"autoUpgrade": True, "autoRepair": True}})
        d["autoscaling"] = {"enableNodeAutoprovisioning": True,
                            "autoprovisioningNodePoolDefaults": {
                                "serviceAccount": pool["config"]["serviceAccount"],
                                "management": {"autoUpgrade": True, "autoRepair": True},
                                "shieldedInstanceConfig": {"enableSecureBoot": True,
                                                           "enableIntegrityMonitoring": True},
                                "bootDiskKmsKey": KMS}}
        d["securityPostureConfig"] = {"mode": "BASIC", "vulnerabilityMode": "VULNERABILITY_BASIC"}
        d["confidentialNodes"] = {"enabled": True}
        d["maintenancePolicy"] = {"window": {"maintenanceExclusions": {
            "freeze-2020": {"startTime": LONG_AGO, "endTime": "2020-01-08T00:00:00Z",
                            "maintenanceExclusionOptions": {"scope": "NO_UPGRADES"}}}}}
        d["resourceLabels"] = {"owner": "platform", "env": "prod"}
        d["networkConfig"]["network"] = f"projects/{F.PROJECT_ID}/global/networks/prod"
        d["controlPlaneEndpointsConfig"] = {"dnsEndpointConfig": {"allowExternalTraffic": False}}
        d["nodePoolDefaults"] = {"nodeConfigDefaults": {
            "nodeKubeletConfig": {"insecureKubeletReadonlyPortEnabled": False}}}
    else:
        d["ipAllocationPolicy"] = {"useRoutes": True}
        d["privateClusterConfig"] = {"enablePrivateNodes": False, "enablePrivateEndpoint": False,
                                     "masterGlobalAccessConfig": {"enabled": True}}
        d["networkConfig"]["datapathProvider"] = "LEGACY_DATAPATH"
        pool["config"]["kubeletConfig"] = {"insecureKubeletReadonlyPortEnabled": True}
        d["autoscaling"] = {"enableNodeAutoprovisioning": True,
                            "autoprovisioningNodePoolDefaults": {"serviceAccount": "default"}}
        d["securityPostureConfig"] = {"mode": "DISABLED", "vulnerabilityMode": "VULNERABILITY_DISABLED"}
        d["confidentialNodes"] = {"enabled": False}
        d["maintenancePolicy"] = {"window": {"maintenanceExclusions": {
            "freeze-forever": {"startTime": LONG_AGO, "endTime": FAR_FUTURE,
                               "maintenanceExclusionOptions": {"scope": "NO_UPGRADES"}}}}}
        d["resourceLabels"] = {}
        d["network"] = "default"
        d["controlPlaneEndpointsConfig"] = {"dnsEndpointConfig": {"allowExternalTraffic": True}}
    if autopilot:
        d.pop("nodePools", None)
        d["nodePoolAutoConfig"] = {"nodeKubeletConfig": {"insecureKubeletReadonlyPortEnabled": False}}
    return a


# ── serverless ────────────────────────────────────────────────────────────────
def function_platform(name: str, *, hardened: bool = True) -> dict:
    a = F.function(name)
    d = _data(a)
    if hardened:
        d["vpcConnector"] = f"projects/{F.PROJECT_ID}/locations/us-central1/connectors/egress"
        d["vpcConnectorEgressSettings"] = "ALL_TRAFFIC"
        d["environmentVariables"] = {"LOG_LEVEL": "info", "DB_PASSWORD_SECRET_NAME": "db-password",
                                     "TOKEN_TTL": "3600"}
        d["maxInstances"] = 10
    else:
        d["runtime"] = "nodejs10"
        d["environmentVariables"] = {"DB_PASSWORD": "literal-value-for-test-1234",
                                     "STRIPE_API_KEY": "sk-test-literal-value-0000"}
        d["maxInstances"] = 0
    return a


def function_gen2(name: str) -> dict:
    """A 2nd-gen function (``serviceConfig`` shape), configured."""
    return F.asset("cloudfunctions.googleapis.com/Function",
                   f"//cloudfunctions.googleapis.com/projects/{F.PROJECT_ID}/locations/us-central1/functions/{name}",
                   {"name": f"projects/{F.PROJECT_ID}/locations/us-central1/functions/{name}",
                    "environment": "GEN_2", "state": "ACTIVE",
                    "buildConfig": {"runtime": "python312"},
                    "serviceConfig": {"ingressSettings": "ALLOW_INTERNAL_ONLY",
                                      "serviceAccountEmail": "fn-sa@acme-prod.iam.gserviceaccount.com",
                                      "vpcConnector": f"projects/{F.PROJECT_ID}/locations/us-central1/connectors/egress",
                                      "vpcConnectorEgressSettings": "ALL_TRAFFIC",
                                      "maxInstanceCount": 20,
                                      "environmentVariables": {"LOG_LEVEL": "debug"}}})


def run_platform(name: str, *, hardened: bool = True) -> dict:
    a = F.run_service(name)
    d = _data(a)
    tmpl = d["spec"]["template"]
    if hardened:
        tmpl["metadata"] = {"annotations": {
            "run.googleapis.com/vpc-access-connector": "egress",
            "run.googleapis.com/vpc-access-egress": "all-traffic"}}
        tmpl["spec"]["containers"] = [{"image": "us-docker.pkg.dev/acme/images/api:1",
                                       "env": [{"name": "LOG_LEVEL", "value": "info"},
                                               {"name": "DB_PASSWORD",
                                                "valueFrom": {"secretKeyRef": {"name": "db-password", "key": "latest"}}}]}]
    else:
        tmpl["metadata"] = {"annotations": {
            "run.googleapis.com/vpc-access-connector": "egress",
            "run.googleapis.com/vpc-access-egress": "private-ranges-only"}}
        tmpl["spec"]["containers"] = [{"image": "us-docker.pkg.dev/acme/images/api:1",
                                       "env": [{"name": "API_KEY", "value": "literal-value-for-test-1234"}]}]
    return a


def appengine_version(service: str, version: str, *, runtime: str = "python312",
                      security_level: str = "SECURE_ALWAYS", serving: bool = True,
                      number: str = F.PROJECT, project_id: str = F.PROJECT_ID) -> dict:
    return F.asset("appengine.googleapis.com/Version",
                   f"//appengine.googleapis.com/apps/{project_id}/services/{service}/versions/{version}",
                   {"name": f"apps/{project_id}/services/{service}/versions/{version}", "id": version,
                    "runtime": runtime, "env": "standard",
                    "servingStatus": "SERVING" if serving else "STOPPED",
                    "handlers": [{"urlRegex": "/.*", "securityLevel": security_level,
                                  "script": {"scriptPath": "auto"}}]},
                   project=number, location="us-central")


def build_trigger_platform(name: str, *, hardened: bool = True) -> dict:
    a = F.build_trigger(name)
    d = _data(a)
    if hardened:
        d["approvalConfig"] = {"approvalRequired": True}
        d["github"] = {"owner": "acme", "name": "api", "push": {"branch": "^main$"}}
        d["substitutions"] = {"_REGION": "us-central1", "_API_KEY_SECRET_NAME": "api-key"}
    else:
        d["approvalConfig"] = {"approvalRequired": False}
        d["github"] = {"owner": "acme", "name": "api",
                       "pullRequest": {"branch": ".*", "commentControl": "COMMENTS_DISABLED"}}
        d["substitutions"] = {"_API_KEY": "literal-value-for-test-1234"}
    return a


# ── logging ───────────────────────────────────────────────────────────────────
BEYOND_CIS_FILTERS = {
    "sa-changes": 'protoPayload.methodName="google.iam.admin.v1.CreateServiceAccount" OR '
                  'protoPayload.methodName="google.iam.admin.v1.DeleteServiceAccount"',
    "sa-keys": 'protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"',
    "bucket-delete": 'protoPayload.methodName="storage.buckets.delete"',
    "kms-changes": 'protoPayload.serviceName="cloudkms.googleapis.com" AND '
                   '(protoPayload.methodName:"DestroyCryptoKeyVersion" OR '
                   'protoPayload.methodName:"DisableCryptoKeyVersion" OR '
                   'protoPayload.methodName:"UpdateCryptoKey")',
    "org-policy": 'protoPayload.methodName="SetOrgPolicy" OR protoPayload.methodName:"orgpolicy.v2.OrgPolicy"',
    "public-grant": 'protoPayload.methodName="SetIamPolicy" AND '
                    '(protoPayload.serviceData.policyDelta.bindingDeltas.member="allUsers" OR '
                    'protoPayload.serviceData.policyDelta.bindingDeltas.member="allAuthenticatedUsers")',
    "gce-changes": 'resource.type="gce_instance" AND (protoPayload.methodName:"compute.instances.insert" '
                   'OR protoPayload.methodName:"compute.instances.delete" OR '
                   'protoPayload.methodName:"compute.instances.setMetadata" OR '
                   'protoPayload.methodName:"compute.instances.setServiceAccount" OR '
                   'protoPayload.methodName:"compute.instances.setIamPolicy" OR '
                   'protoPayload.methodName:"compute.instances.start" OR '
                   'protoPayload.methodName:"compute.instances.stop")',
}
DEFAULT_SINK_FILTER = ('NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT '
                       'LOG_ID("externalaudit.googleapis.com/activity")')


def default_sink(*, exclusions=(), number: str = F.PROJECT, project_id: str = F.PROJECT_ID) -> dict:
    a = F.asset("logging.googleapis.com/LogSink",
                f"//logging.googleapis.com/projects/{project_id}/sinks/_Default",
                {"name": "_Default", "filter": DEFAULT_SINK_FILTER,
                 "destination": f"logging.googleapis.com/projects/{project_id}/locations/global/buckets/_Default",
                 "exclusions": [dict(e) for e in exclusions]},
                project=number, location="global")
    return a


def sink_to(name: str, destination: str) -> dict:
    a = F.log_sink(name)
    _data(a)["destination"] = destination
    return a


def sink_with_exclusions(name: str, destination: str, *exclusions, number: str = F.PROJECT) -> dict:
    """An export sink with an empty filter and the given exclusions (R-71), in ``number``."""
    a = sink_to(name, destination)
    if number != F.PROJECT:
        a = F.in_project(a, number)
    _data(a)["exclusions"] = [dict(e) for e in exclusions]
    return a


def log_bucket_cmek(name: str = "audit") -> dict:
    a = F.log_bucket(name)
    _data(a)["cmekSettings"] = {"kmsKeyName": KMS}
    return a


# ── AI ────────────────────────────────────────────────────────────────────────
def notebook_platform(name: str, *, hardened: bool = True) -> dict:
    a = F.notebook(name)
    md = _data(a)["metadata"]
    if hardened:
        md.update({"notebook-upgrade-schedule": "0 2 * * SUN", "idle-timeout-seconds": "3600",
                   "proxy-mode": "mail", "proxy-user-mail": "ds@acme.com",
                   "notebook-disable-terminal": "true", "notebook-disable-downloads": "true"})
    else:
        md.update({"idle-timeout-seconds": "0", "proxy-mode": "project_editors",
                   "notebook-disable-terminal": "false", "notebook-disable-downloads": "false"})
    return a


def vertex_model(name: str, *, kms=KMS) -> dict:
    data = {"name": f"projects/{F.PROJECT}/locations/us-central1/models/{name}", "displayName": name}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return F.asset("aiplatform.googleapis.com/Model",
                   f"//aiplatform.googleapis.com/projects/{F.PROJECT}/locations/us-central1/models/{name}", data)


def vertex_dataset(name: str, *, kms=KMS) -> dict:
    data = {"name": f"projects/{F.PROJECT}/locations/us-central1/datasets/{name}", "displayName": name}
    if kms:
        data["encryptionSpec"] = {"kmsKeyName": kms}
    return F.asset("aiplatform.googleapis.com/Dataset",
                   f"//aiplatform.googleapis.com/projects/{F.PROJECT}/locations/us-central1/datasets/{name}", data)


# ── the rows ──────────────────────────────────────────────────────────────────
def _hardened() -> Dict[str, List[dict]]:
    return {
        "gke_clusters": [gke_platform_cluster("platform-prod"),
                         gke_platform_cluster("platform-auto", autopilot=True)],
        "functions": [function_platform("egress-hook"), function_gen2("hook-v2")],
        "run_services": [run_platform("egress-api")],
        "appengine": [appengine_version("default", "v2")],
        "cloudbuild_triggers": [build_trigger_platform("release")],
        "log_metrics": [F.log_metric(k, v) for k, v in BEYOND_CIS_FILTERS.items()],
        "alert_policies": [F.alert_policy(f"alert-{k}", k) for k in BEYOND_CIS_FILTERS],
        "log_sinks": [default_sink(),
                      sink_to("to-bq", f"bigquery.googleapis.com/projects/{F.PROJECT_ID}/datasets/audit")],
        "log_buckets": [log_bucket_cmek("audit")],
        "notebook_instances": [notebook_platform("ds-locked")],
        "vertex_models": [vertex_model("scoring")],
        "vertex_datasets": [vertex_dataset("training")],
    }


def _exposed() -> Dict[str, List[dict]]:
    return {
        "gke_clusters": [gke_platform_cluster("platform-legacy", hardened=False)],
        "functions": [function_platform("legacy-hook", hardened=False)],
        "run_services": [run_platform("legacy-egress-api", hardened=False)],
        "appengine": [appengine_version("legacy", "v1", runtime="python27", security_level="SECURE_OPTIONAL",
                                        number=F.DEV, project_id=F.DEV_ID)],
        "cloudbuild_triggers": [build_trigger_platform("any-branch", hardened=False)],
        "log_sinks": [default_sink(exclusions=({"name": "drop-gcs", "filter": 'resource.type="gcs_bucket"'},),
                                   number=F.DEV, project_id=F.DEV_ID),
                      sink_to("to-elsewhere", "pubsub.googleapis.com/projects/somebody-elses-project/topics/logs"),
                      # R-71: no filter, and an exclusion that drops every audit log
                      sink_with_exclusions("dev-export", "storage.googleapis.com/acme-dev-audit",
                                           {"name": "no-audit", "filter": 'logName:"cloudaudit.googleapis.com"'},
                                           number=F.DEV)],
        "log_buckets": [F.in_project(F.log_bucket("_Default", retention_days=30, locked=False), F.DEV)],
        "notebook_instances": [notebook_platform("ds-shared", hardened=False)],
        "vertex_models": [vertex_model("legacy-scoring", kms=None)],
        "vertex_datasets": [vertex_dataset("legacy-training", kms=None)],
        "enabled_services": [F.enabled_service("generativelanguage.googleapis.com")],
    }


def _per_family(build) -> Dict[str, object]:
    """family -> a zero-argument builder of fresh rows, so no estate shares a dict with
    another (``_fake_gcp._merge`` calls each value)."""
    return {fam: (lambda fam=fam: copy.deepcopy(build()[fam])) for fam in build()}


HARDENED = _per_family(_hardened)
EXPOSED = _per_family(_exposed)
