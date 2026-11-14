"""The data family's fixture for the fake Cloud Asset Inventory (tests/_fake_gcp.py).

``_fake_gcp._extensions`` loads every ``_fake_gcp_ext_*.py`` module and merges its
``HARDENED`` and ``EXPOSED`` dicts (family -> rows) into the estates, so a family module's
rows live beside it and nobody edits ``_fake_gcp.py`` to add one.

The builders here extend ``_fake_gcp``'s: a Cloud SQL instance with labels and a server CA
certificate, a Dataproc cluster with Kerberos and Shielded VMs, and the families the core
estate did not populate (Pub/Sub subscriptions, Artifact Registry repositories, Cloud
Composer environments). The plugin test scans the exposed estate against the REAL clock,
so every hardened date here is far in the future and every exposed one is in the past.
"""
from __future__ import annotations

import os
import sys
from typing import Dict, List, Optional, Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402

KEY = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
LABELS = {"owner": "data-platform", "env": "prod", "data": "confidential"}
PUSH_ENDPOINT = "https://hooks.example.com/pubsub"
#: Every PostgreSQL flag this module's table asks for, at its wanted value.
PG_EXTRA_FLAGS = {"log_error_verbosity": "default", "log_statement": "ddl", "log_hostname": "off",
                  "log_parser_stats": "off", "log_planner_stats": "off", "log_executor_stats": "off",
                  "log_statement_stats": "off", "log_temp_files": "0", "log_lock_waits": "on",
                  "log_checkpoints": "on", "log_duration": "on", "cloudsql.iam_authentication": "on"}
MYSQL_FLAGS = {"skip_show_database": "on", "local_infile": "off", "cloudsql_iam_authentication": "on"}


def _data(row: dict) -> dict:
    return row["resource"]["data"]


def sql_instance(name: str, *, labels: Optional[dict] = None, ca_expires: Optional[str] = None,
                 **kw) -> dict:
    row = F.sql_instance(name, **kw)
    d = _data(row)
    if labels is not None:
        d["settings"]["userLabels"] = dict(labels)
    if ca_expires:
        d["serverCaCert"] = {"kind": "sql#sslCert", "commonName": f"ca-{name}",
                             "expirationTime": ca_expires}
    return row


def bq_dataset(name: str, *, labels: Optional[dict] = None, **kw) -> dict:
    row = F.bq_dataset(name, **kw)
    if labels is not None:
        _data(row)["labels"] = dict(labels)
    return row


def topic(name: str, *, labels: Optional[dict] = None, **kw) -> dict:
    row = F.topic(name, **kw)
    if labels is not None:
        _data(row)["labels"] = dict(labels)
    return row


def subscription(name: str, *, topic_name: str = "orders", push_endpoint: Optional[str] = None,
                 oidc_sa: Optional[str] = None, dead_letter: Optional[str] = None) -> dict:
    data = {"name": f"projects/{F.PROJECT_ID}/subscriptions/{name}",
            "topic": f"projects/{F.PROJECT_ID}/topics/{topic_name}",
            "ackDeadlineSeconds": 10, "pushConfig": {}}
    if push_endpoint:
        data["pushConfig"]["pushEndpoint"] = push_endpoint
        if oidc_sa:
            data["pushConfig"]["oidcToken"] = {"serviceAccountEmail": oidc_sa,
                                               "audience": push_endpoint}
    if dead_letter:
        data["deadLetterPolicy"] = {"deadLetterTopic": f"projects/{F.PROJECT_ID}/topics/{dead_letter}",
                                    "maxDeliveryAttempts": 5}
    return F.asset("pubsub.googleapis.com/Subscription",
                   f"//pubsub.googleapis.com/projects/{F.PROJECT_ID}/subscriptions/{name}", data,
                   location="global")


def artifact_repo(name: str, *, fmt: str = "DOCKER", kms: Optional[str] = KEY,
                  immutable: Optional[bool] = True, cleanup: Optional[str] = "DELETE",
                  dry_run: bool = False, mode: str = "STANDARD_REPOSITORY") -> dict:
    """``cleanup`` is the action of the one policy ('DELETE', 'KEEP') or None for none."""
    data = {"name": f"projects/{F.PROJECT_ID}/locations/us/repositories/{name}", "format": fmt,
            "mode": mode}
    if kms:
        data["kmsKeyName"] = kms
    if fmt == "DOCKER" and immutable is not None:
        data["dockerConfig"] = {"immutableTags": immutable}
    if cleanup:
        data["cleanupPolicies"] = {"policy-1": {"id": "policy-1", "action": cleanup,
                                                "condition": {"tagState": "UNTAGGED",
                                                              "olderThan": "2592000s"}}}
    if dry_run:
        data["cleanupPolicyDryRun"] = True
    return F.asset("artifactregistry.googleapis.com/Repository",
                   f"//artifactregistry.googleapis.com/projects/{F.PROJECT_ID}/locations/us/repositories/{name}",
                   data, location="us")


def redis(name: str, *, version: Optional[str] = "REDIS_7_2", **kw) -> dict:
    row = F.redis(name, **kw)
    if version:
        _data(row)["redisVersion"] = version
    return row


def dataproc(name: str, *, kerberos: Optional[bool] = True,
             sa: Optional[str] = "dp@acme-prod.iam.gserviceaccount.com",
             shielded: Optional[bool] = True, labels: Optional[dict] = None,
             image: Optional[str] = "2.2.26-debian12", **kw) -> dict:
    row = F.dataproc(name, **kw)
    d = _data(row)
    cfg = d["config"]
    gce = cfg["gceClusterConfig"]
    if kerberos is not None:
        cfg["securityConfig"] = {"kerberosConfig": {"enableKerberos": kerberos}}
    if sa is None:
        gce.pop("serviceAccount", None)
    else:
        gce["serviceAccount"] = sa
    if shielded is not None:
        gce["shieldedInstanceConfig"] = {"enableSecureBoot": shielded, "enableVtpm": shielded,
                                         "enableIntegrityMonitoring": shielded}
    if image:
        cfg["softwareConfig"] = {"imageVersion": image}
    # Dataproc stamps its own labels on every cluster; they name no owner.
    d["labels"] = {"goog-dataproc-cluster-name": name, **(labels or {})}
    return row


def spanner_db(name: str, *, drop_protection: Optional[bool] = True, **kw) -> dict:
    row = F.spanner_db(name, **kw)
    if drop_protection is not None:
        _data(row)["enableDropProtection"] = drop_protection
    return row


def composer(name: str, *, private: Optional[bool] = True,
             allowed_ips: Optional[Sequence[str]] = ("203.0.113.0/24",),
             kms: Optional[str] = KEY, sa: Optional[str] = "composer@acme-prod.iam.gserviceaccount.com",
             labels: Optional[dict] = None, image: Optional[str] = "composer-3-airflow-2.9.3-build.4",
             config: bool = True) -> dict:
    cfg: dict = {"nodeConfig": {}, "privateEnvironmentConfig": {}}
    if image:
        cfg["softwareConfig"] = {"imageVersion": image}
    if private is not None:
        cfg["privateEnvironmentConfig"]["enablePrivateEnvironment"] = private
    if allowed_ips is not None:
        cfg["webServerNetworkAccessControl"] = {
            "allowedIpRanges": [{"value": r, "description": "operators"} for r in allowed_ips]}
    if kms:
        cfg["encryptionConfig"] = {"kmsKeyName": kms}
    if sa:
        cfg["nodeConfig"]["serviceAccount"] = sa
    data = {"name": f"projects/{F.PROJECT_ID}/locations/us-central1/environments/{name}",
            "state": "RUNNING"}
    if config:
        data["config"] = cfg
    if labels is not None:
        data["labels"] = dict(labels)
    return F.asset("composer.googleapis.com/Environment",
                   f"//composer.googleapis.com/projects/{F.PROJECT_ID}/locations/us-central1/environments/{name}",
                   data)


def kms_key_iam_users(name: str, count: int,
                      role: str = "roles/cloudkms.cryptoKeyEncrypterDecrypter") -> dict:
    members = [f"serviceAccount:app-{i}@acme-prod.iam.gserviceaccount.com" for i in range(count)]
    return F.kms_key_iam(name, (role, *members))


# ── the rows merged into the estates ─────────────────────────────────────────
HARDENED: Dict[str, List[dict]] = {
    "sql_instances": [
        sql_instance("pg-hardened", version="POSTGRES_17", flags={**F.PG_FLAGS, **PG_EXTRA_FLAGS},
                     labels=LABELS, ca_expires="2099-01-01T00:00:00Z"),
        sql_instance("mysql-hardened", version="MYSQL_8_4", flags=MYSQL_FLAGS, labels=LABELS,
                     ca_expires="2099-01-01T00:00:00Z"),
    ],
    "bq_datasets": [bq_dataset("labelled", labels=LABELS)],
    "pubsub_topics": [topic("labelled-events", labels=LABELS)],
    "pubsub_subscriptions": [
        subscription("orders-pull", dead_letter="orders-dlq"),
        subscription("orders-push", push_endpoint=PUSH_ENDPOINT,
                     oidc_sa="pubsub-push@acme-prod.iam.gserviceaccount.com", dead_letter="orders-dlq"),
    ],
    "artifact_repos": [artifact_repo("images"), artifact_repo("libs", fmt="MAVEN")],
    "redis_instances": [redis("cache-7")],
    "dataproc_clusters": [dataproc("etl-secure", labels=LABELS)],
    "spanner_databases": [spanner_db("ledger-protected")],
    "composer_environments": [composer("orchestrator", labels=LABELS)],
}

EXPOSED: Dict[str, List[dict]] = {
    "sql_instances": [sql_instance("pg-eol", version="POSTGRES_12", ca_expires="2025-06-01T00:00:00Z")],
    "bq_datasets": [bq_dataset("shared-gmail",
                               access=({"role": "READER", "userByEmail": "someone@gmail.com"},))],
    "kms_key_iam": [kms_key_iam_users("shared", 4)],
    "secret_iam": [F.secret_iam("domain-token", ("roles/secretmanager.secretAccessor", "domain:acme.com"))],
    "pubsub_subscriptions": [subscription("orders-push-open", push_endpoint=PUSH_ENDPOINT)],
    "artifact_repos": [artifact_repo("legacy-images", kms=None, immutable=False, cleanup=None)],
    "redis_instances": [redis("cache-5", version="REDIS_5_0")],
    "dataproc_clusters": [dataproc("legacy-etl-1", kerberos=False, sa=None, shielded=False,
                                   image="1.5.75-debian10")],
    "composer_environments": [composer("legacy-airflow", private=False, allowed_ips=("0.0.0.0/0",),
                                       kms=None, sa=F.DEFAULT_SA,
                                       image="composer-1.20.12-airflow-1.10.15")],
}
