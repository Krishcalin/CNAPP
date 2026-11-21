"""GCP data-plane checks: Cloud SQL, BigQuery, Cloud KMS, Secret Manager, Pub/Sub,
Artifact Registry, Memorystore, Dataproc, Cloud Composer and the other managed data
services.

Read from Cloud Asset Inventory: ``sql_instances``, ``bq_datasets``, ``bq_tables``,
``kms_keys``, ``kms_key_iam``, ``secrets``, ``secret_iam``, ``pubsub_topics``,
``pubsub_topic_iam``, ``pubsub_subscriptions``, ``artifact_repos``, ``artifact_repo_iam``,
``redis_instances``, ``dataproc_clusters``, ``spanner_databases``, ``bigtable_clusters``,
``filestore_instances``, ``composer_environments``.

The Cloud SQL flag checks are engine-specific: a flag is judged only on the engine it
belongs to, and an instance that does not state its flags is NOT STATED, never passed.

Two checks judge a DATE (an engine version's upstream end of support, a server CA
certificate's expiry). They judge against the snapshot's collection time, bound by
``bind`` before a run, so a replayed snapshot gives the same answer and a snapshot with no
collection time is NOT STATED rather than judged against today.
"""
from __future__ import annotations

from typing import Callable, Dict, Optional, Tuple

from engine import gcp_common as G
from engine.gcp_checks_iam import CONSUMER_DOMAINS
from engine.gcp_inventory import AssetRecord, Snapshot, bindings

SECTION = "GCP-DATA"
KMS_MAX_ROTATION_DAYS = 90
#: A server CA certificate this close to expiry is a finding: rotation is a two-step
#: operation (create, distribute, rotate) that cannot be done safely in an outage.
SQL_CA_WARN_DAYS = 30
#: Security Health Analytics' threshold for "too many KMS users".
KMS_MAX_KEY_USERS = 3

#: Cloud SQL database versions and the date upstream community support ended or ends
#: (the PostgreSQL release schedule, Oracle's lifetime support policy for MySQL and
#: Microsoft's for SQL Server, extended support where the vendor publishes one). A version
#: past its date is unsupported upstream whatever Cloud SQL's own extended support still
#: runs; one absent from the table is NOT STATED, never passed. Longest prefix wins.
_SQL_UPSTREAM_EOL = {
    "MYSQL_5_6": "2021-02-05", "MYSQL_5_7": "2023-10-31", "MYSQL_8_0": "2026-04-30",
    "MYSQL_8_4": "2032-04-30",
    "POSTGRES_9_6": "2021-11-11", "POSTGRES_10": "2022-11-10", "POSTGRES_11": "2023-11-09",
    "POSTGRES_12": "2024-11-14", "POSTGRES_13": "2025-11-13", "POSTGRES_14": "2026-11-12",
    "POSTGRES_15": "2027-11-11", "POSTGRES_16": "2028-11-09", "POSTGRES_17": "2029-11-08",
    "POSTGRES_18": "2030-11-14",
    "SQLSERVER_2017": "2027-10-12", "SQLSERVER_2019": "2030-01-08",
    "SQLSERVER_2022": "2033-01-11",
}
#: The IAM database authentication flag, by engine prefix. SQL Server has none.
_SQL_IAM_AUTH_FLAG = {"POSTGRES": "cloudsql.iam_authentication",
                      "MYSQL": "cloudsql_iam_authentication"}
#: Roles that USE a Cloud KMS key (encrypt, decrypt, sign, verify). Their holders are the
#: key's users; cloudkms.admin manages the key but cannot use it, so it is not here.
_KMS_USE_ROLES = frozenset((
    "roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.cryptoKeyEncrypter",
    "roles/cloudkms.cryptoKeyDecrypter", "roles/cloudkms.cryptoOperator",
    "roles/cloudkms.signer", "roles/cloudkms.signerVerifier", "roles/owner"))
#: Consumer identity domains: the hierarchy module's list plus public Google Groups,
#: whose membership is managed by whoever owns the group, outside the organization.
_CONSUMER_DOMAINS = frozenset(CONSUMER_DOMAINS) | {"googlegroups.com"}
#: Labels Google writes on a resource itself (goog-dataproc-*, goog-composer-*) name no
#: owner, so a labels check does not count them.
_GOOGLE_LABEL_PREFIX = "goog-"

#: Cloud SQL flags CIS asks about: (engine prefix, flag, wanted value or None for "set")
_SQL_FLAGS = {
    "GCP-SQL-10": ("MYSQL", "skip_show_database", "on"),
    "GCP-SQL-11": ("MYSQL", "local_infile", "off"),
    "GCP-SQL-12": ("POSTGRES", "log_connections", "on"),
    "GCP-SQL-13": ("POSTGRES", "log_disconnections", "on"),
    "GCP-SQL-14": ("POSTGRES", "log_min_messages", "warning"),
    "GCP-SQL-15": ("POSTGRES", "log_min_error_statement", "error"),
    "GCP-SQL-16": ("POSTGRES", "log_min_duration_statement", "-1"),
    "GCP-SQL-17": ("POSTGRES", "cloudsql.enable_pgaudit", "on"),
    "GCP-SQL-18": ("SQLSERVER", "external scripts enabled", "off"),
    "GCP-SQL-19": ("SQLSERVER", "cross db ownership chaining", "off"),
    "GCP-SQL-20": ("SQLSERVER", "user connections", None),
    "GCP-SQL-21": ("SQLSERVER", "user options", "unset"),
    "GCP-SQL-22": ("SQLSERVER", "remote access", "off"),
    "GCP-SQL-23": ("SQLSERVER", "3625", "on"),
    "GCP-SQL-24": ("SQLSERVER", "contained database authentication", "off"),
    # CIS 6.2.1 and 6.2.4 (v5.0.0): accepted values are in _FLAG_ACCEPTS.
    "GCP-SQL-25": ("POSTGRES", "log_error_verbosity", "default"),
    "GCP-SQL-26": ("POSTGRES", "log_statement", "ddl"),
    # The PostgreSQL flags CIS 1.x asked for and the CSPM catalogues (Prisma Cloud,
    # Defender for Cloud, CloudSploit, Steampipe) still do: statistics flags that must be
    # off, and event classes that must be logged.
    "GCP-SQL-27": ("POSTGRES", "log_hostname", "off"),
    "GCP-SQL-28": ("POSTGRES", "log_parser_stats", "off"),
    "GCP-SQL-29": ("POSTGRES", "log_planner_stats", "off"),
    "GCP-SQL-30": ("POSTGRES", "log_executor_stats", "off"),
    "GCP-SQL-31": ("POSTGRES", "log_statement_stats", "off"),
    "GCP-SQL-32": ("POSTGRES", "log_temp_files", "0"),
    "GCP-SQL-33": ("POSTGRES", "log_lock_waits", "on"),
    "GCP-SQL-34": ("POSTGRES", "log_checkpoints", "on"),
    "GCP-SQL-35": ("POSTGRES", "log_duration", "on"),
}
#: Flags that accept more than one value: what the generated risk text says is wanted.
_FLAG_ACCEPTS = {"log_error_verbosity": "'default' or 'terse' (never 'verbose')",
                 "user connections": "0 or unset (a non-limiting value)",
                 "log_statement": "'ddl', 'mod' or 'all' (never 'none')"}
#: Statistics flags: on, they flood the log; the defect is noise, not a missing record.
_FLAG_NOISE = frozenset(("log_hostname", "log_parser_stats", "log_planner_stats",
                         "log_executor_stats", "log_statement_stats"))
#: Event-class flags: off, an event an investigation reads is never written.
_FLAG_EVENT = frozenset(("log_temp_files", "log_lock_waits", "log_checkpoints", "log_duration"))
_PG_LEVELS = ["debug5", "debug4", "debug3", "debug2", "debug1", "info", "notice",
              "warning", "error", "log", "fatal", "panic"]

_D = [
    G.define("GCP-SQL-01", SECTION, "HIGH", G.BOUNDARY,
             "gcloud sql instances patch <INSTANCE> --no-assign-ip --network=<VPC>",
             "The Cloud SQL instance has a public IP address. Every authorized network, and "
             "the proxy's authentication, then stand between the internet and the database; "
             "with a 0.0.0.0/0 authorized network (GCP-SQL-02) nothing does. Google's threat "
             "reports show databases with weak or default credentials on public addresses "
             "being found and ransomed within hours. Private IP over the VPC, with the Cloud "
             "SQL Auth Proxy for clients outside it, removes the address entirely.",
             "The database accepts connections from the internet, gated by its own password.",
             ("Enable private IP: gcloud sql instances patch <INSTANCE> --network=<VPC> "
              "(requires a private services access range).",
              "Move clients to the private address or the Auth Proxy, then remove the public "
              "one: gcloud sql instances patch <INSTANCE> --no-assign-ip.",
              "Enforce the organization policy sql.restrictPublicIp."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-02", SECTION, "CRITICAL", G.NETWORK,
             "gcloud sql instances patch <INSTANCE> --clear-authorized-networks",
             "The Cloud SQL instance has a public IP and an authorized network of 0.0.0.0/0 "
             "(or another range covering the internet). The database port is then open to "
             "every address on the internet and the only protection left is the database "
             "password, which brute-force tooling tests at thousands of attempts per minute. "
             "This is the configuration behind the public database breaches that make the "
             "news, and in GCP it is a single line in the instance settings.",
             "The database is reachable from the whole internet; its password is the only control.",
             ("Remove the open range: gcloud sql instances patch <INSTANCE> "
              "--clear-authorized-networks (then add the specific client ranges).",
              "Move to private IP and the Auth Proxy (GCP-SQL-01).",
              "Rotate every database credential and review the instance's logs for connections "
              "from unknown addresses."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-03", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud sql instances patch <INSTANCE> --ssl-mode=ENCRYPTED_ONLY",
             "The Cloud SQL instance does not require encrypted connections (requireSsl is "
             "off, or sslMode allows unencrypted). Clients that connect over the public "
             "address or across a shared network then send credentials and query results "
             "in the clear, where anyone on the path can read or alter them. Requiring TLS "
             "(and, for the strongest setting, client certificates) makes an unencrypted "
             "connection fail rather than silently succeed.",
             "Database credentials and data can cross the network unencrypted.",
             ("Require TLS: gcloud sql instances patch <INSTANCE> --ssl-mode=ENCRYPTED_ONLY "
              "(or TRUSTED_CLIENT_CERTIFICATE_REQUIRED).",
              "Update clients to connect with TLS, or through the Auth Proxy which always does.",
              "Re-run the scan."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-04", SECTION, "MEDIUM", G.RECOVERY,
             "gcloud sql instances patch <INSTANCE> --backup-start-time=02:00",
             "Automated backups are disabled on the Cloud SQL instance. Without them a "
             "dropped table, a ransomware actor's encryption of the data, or a corrupting "
             "migration is unrecoverable beyond whatever an application exported itself. "
             "Automated backups are the baseline for any database holding data that cannot "
             "be regenerated, and point-in-time recovery (GCP-SQL-05) builds on them.",
             "Deleted or corrupted data cannot be restored.",
             ("Enable daily backups: gcloud sql instances patch <INSTANCE> "
              "--backup-start-time=02:00.",
              "Set a retention count that covers the organization's recovery objective: "
              "--retained-backups-count=<N>.",
              "Test a restore to a new instance."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-05", SECTION, "LOW", G.RECOVERY,
             "gcloud sql instances patch <INSTANCE> --enable-point-in-time-recovery",
             "Point-in-time recovery (binary logging on MySQL, PITR on PostgreSQL and SQL "
             "Server) is off. A daily backup restores to last night; PITR restores to the "
             "minute before the mistake or the attack, which for a transactional database "
             "is the difference between losing a day of orders and losing none. It also "
             "requires automated backups to be on.",
             "Recovery loses every transaction since the last daily backup.",
             ("Enable it: gcloud sql instances patch <INSTANCE> --enable-point-in-time-recovery "
              "(MySQL: --enable-bin-log).",
              "Set the transaction log retention days the recovery objective needs.",
              "Rehearse a point-in-time restore."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-06", SECTION, "LOW", G.CONFIG,
             "gcloud sql instances patch <INSTANCE> --deletion-protection",
             "Deletion protection is off on the Cloud SQL instance. One API call, from a "
             "mistaken script or a compromised identity with cloudsql.instances.delete, "
             "removes the instance and its automated backups with it. Deletion protection "
             "makes the delete fail until a second deliberate change clears the flag, which "
             "is a cheap gate against the single most destructive action available on the "
             "resource.",
             "The instance and its backups can be deleted in one call.",
             ("Enable it: gcloud sql instances patch <INSTANCE> --deletion-protection.",
              "Apply to every production instance.",
              "Re-run the scan."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-07", SECTION, "LOW", G.AT_REST,
             "gcloud sql instances create <INSTANCE> --disk-encryption-key=<KMS_KEY>",
             "The Cloud SQL instance is encrypted with a Google-managed key only. Google "
             "encrypts every instance at rest, so this is a control finding: a customer-"
             "managed key lets the organization revoke access to the data and its backups "
             "by disabling the key, audit every use, and meet regulations that require "
             "customer-held keys. The key cannot be added to an existing instance; it is "
             "set at creation.",
             "The organization cannot revoke or audit the key protecting the database.",
             ("Create a key in the instance's region and grant the Cloud SQL service agent "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter.",
              "Create a replacement instance with --disk-encryption-key=<KMS_KEY> and migrate "
              "(replica promotion or export/import).",
              "Scope this to instances whose data classification requires it."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-08", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud sql instances patch <INSTANCE> --enable-password-policy "
             "--password-policy-min-length=12 --password-policy-complexity=COMPLEXITY_DEFAULT",
             "The Cloud SQL instance has no password validation policy. Database users "
             "created without one may have short, simple or reused passwords, and for an "
             "instance that is reachable over a public address the password is the last "
             "control. The policy enforces length, complexity, reuse and a disallow list on "
             "every user the engine manages.",
             "Weak database passwords are permitted.",
             ("Enable the policy: gcloud sql instances patch <INSTANCE> "
              "--enable-password-policy --password-policy-min-length=12 "
              "--password-policy-complexity=COMPLEXITY_DEFAULT --password-policy-reuse-interval=5.",
              "Reset existing weak passwords.",
              "Prefer IAM database authentication where the engine supports it."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-09", SECTION, "LOW", G.RECOVERY,
             "gcloud sql instances patch <INSTANCE> --availability-type=REGIONAL",
             "The Cloud SQL instance is zonal. A zone outage, which Google's SLA does not "
             "protect a zonal instance against, takes the database down until the zone "
             "returns; a regional instance fails over to a standby in another zone "
             "automatically. For a production database this is the availability control the "
             "resilience posture rests on.",
             "A single-zone failure takes the database offline.",
             ("Switch to high availability: gcloud sql instances patch <INSTANCE> "
              "--availability-type=REGIONAL.",
              "Verify application reconnection behaviour on failover.",
              "Scope this to production instances."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-BQ-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "bq update --source dataset.json <PROJECT>:<DATASET>  # remove the allUsers and "
             "allAuthenticatedUsers entries (bq ships with the SDK: gcloud components install bq)",
             "The BigQuery dataset grants access to allUsers or allAuthenticatedUsers. Every "
             "table in it can then be queried by anyone on the internet (or anyone with a "
             "Google account), including through the public BigQuery console, and the "
             "queries are billed to whoever runs them so there is no cost signal to the "
             "owner. Analytical datasets are where the personal and financial data an "
             "organization holds is concentrated, which makes this one of the highest-impact "
             "misconfigurations in GCP.",
             "Every table in the dataset is queryable by anyone.",
             ("Read the access list: bq show --format=prettyjson <PROJECT>:<DATASET>.",
              "Remove the allUsers / allAuthenticatedUsers entries and update: bq update "
              "--source dataset.json <PROJECT>:<DATASET>.",
              "Review the dataset's Data Access logs for queries from unknown principals."),
             "bq_datasets", "list BigQuery datasets"),
    G.define("GCP-BQ-02", SECTION, "LOW", G.AT_REST,
             "bq update --default_kms_key <KMS_KEY> <PROJECT>:<DATASET>  (bq ships with the SDK: "
             "gcloud components install bq)",
             "The BigQuery dataset has no default customer-managed encryption key. New "
             "tables are then encrypted with Google-managed keys only, so the organization "
             "cannot revoke access to them by disabling a key, cannot audit key use, and "
             "cannot meet regulations that require customer-held keys for the data they "
             "hold. The dataset default is what makes every new table compliant without a "
             "per-table step.",
             "New tables cannot be protected or revoked by a key the organization controls.",
             ("Create a key in the dataset's location and grant the BigQuery service account "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter.",
              "Set the default: bq update --default_kms_key <KMS_KEY> <PROJECT>:<DATASET>.",
              "Rewrite existing tables under the key where the data requires (GCP-BQ-03)."),
             "bq_datasets", "list BigQuery datasets"),
    G.define("GCP-BQ-03", SECTION, "LOW", G.AT_REST,
             "bq cp --destination_kms_key=<KMS_KEY> <PROJECT>:<DATASET>.<TABLE> "
             "<PROJECT>:<DATASET>.<TABLE>  (bq ships with the SDK: gcloud components install bq)",
             "The BigQuery table is encrypted with a Google-managed key only. As with the "
             "dataset default, this is a control finding: a customer-managed key gives the "
             "organization revocation, audit and regulatory evidence over the table's data. "
             "It matters most for tables that hold regulated or crown-jewel data.",
             "The table's data cannot be revoked or audited through a key the organization holds.",
             ("Set a dataset default key (GCP-BQ-02) so new tables inherit it.",
              "Re-encrypt the table in place by copying it onto itself with "
              "--destination_kms_key=<KMS_KEY>.",
              "Scope to tables whose classification requires it."),
             "bq_tables", "list BigQuery tables"),
    G.define("GCP-KMS-01", SECTION, "MEDIUM", G.KEY_MGMT,
             "gcloud kms keys update <KEY> --keyring=<RING> --location=<LOC> "
             "--rotation-period=90d --next-rotation-time=<TIME>",
             f"The Cloud KMS key has no automatic rotation, or a rotation period longer than "
             f"{KMS_MAX_ROTATION_DAYS} days. A key version used for years encrypts a growing "
             "body of data with one secret; its compromise, through a leaked wrapped key or "
             "a cryptanalytic advance, exposes all of it, and re-encryption is impractical "
             "after the fact. Rotation bounds the data under any one version and keeps the "
             "key material current, while old versions remain to decrypt old data.",
             "One key version protects an unbounded and growing set of data.",
             ("Set rotation: gcloud kms keys update <KEY> --keyring=<RING> --location=<LOC> "
              "--rotation-period=90d --next-rotation-time=<TIME>.",
              "Re-encrypt long-lived data on the new version where the data requires.",
              "Apply to every ENCRYPT_DECRYPT key."),
             "kms_keys", "list KMS keys"),
    G.define("GCP-KMS-02", SECTION, "CRITICAL", G.PUBLIC_DATA,
             "gcloud kms keys remove-iam-policy-binding <KEY> --keyring=<RING> --location=<LOC> "
             "--member=allUsers --role=<ROLE>",
             "The Cloud KMS key's IAM policy grants a role to allUsers or allAuthenticatedUsers. "
             "With a crypto role anyone can decrypt whatever the key protects: the CMEK-"
             "encrypted buckets, disks, datasets and secrets that reference it. A public "
             "key is a public copy of every ciphertext under it.",
             "Anyone can decrypt everything the key protects.",
             ("Read the policy: gcloud kms keys get-iam-policy <KEY> --keyring=<RING> --location=<LOC>.",
              "Remove the public member and rotate the key.",
              "Review the key's Data Access logs for decrypt calls."),
             "kms_key_iam", "read the IAM policies of KMS keys"),
    G.define("GCP-SEC-01", SECTION, "CRITICAL", G.PUBLIC_DATA,
             "gcloud secrets remove-iam-policy-binding <SECRET> --member=allUsers "
             "--role=roles/secretmanager.secretAccessor",
             "The Secret Manager secret's IAM policy grants a role to allUsers or "
             "allAuthenticatedUsers. With secretAccessor anyone can read the secret's "
             "versions: the database password, the API key, the private key it holds. "
             "A public secret is a published credential.",
             "The secret's value is readable by anyone.",
             ("Remove the public binding: gcloud secrets remove-iam-policy-binding <SECRET> "
              "--member=allUsers --role=<ROLE>.",
              "Rotate the credential the secret holds; treat it as leaked.",
              "Review the secret's access logs."),
             "secret_iam", "read the IAM policies of secrets"),
    G.define("GCP-SEC-02", SECTION, "LOW", G.CRED_ROTATION,
             "gcloud secrets update <SECRET> --next-rotation-time=<TIME> --rotation-period=<PERIOD>",
             "The secret has no rotation schedule. Secret Manager can publish a rotation "
             "notification on a schedule so an automation rotates the underlying credential; "
             "without one the credential is as old as the day it was stored, and every copy "
             "ever taken of it is still valid. Rotation is the control that bounds a leak "
             "nobody noticed.",
             "The credential in the secret is never rotated.",
             ("Set a rotation schedule: gcloud secrets update <SECRET> --rotation-period=90d "
              "--next-rotation-time=<TIME> --topics=<TOPIC>.",
              "Subscribe a rotation function to the topic.",
              "Prefer short-lived credentials where the consumer supports them."),
             "secrets", "list Secret Manager secrets"),
    G.define("GCP-SEC-03", SECTION, "LOW", G.AT_REST,
             "gcloud secrets create <SECRET> --replication-policy=automatic --kms-key-name=<KMS_KEY>",
             "The secret is encrypted with a Google-managed key only. A customer-managed key "
             "lets the organization revoke access to every version by disabling the key and "
             "audit each decryption; for the secrets that guard crown-jewel data that is the "
             "control auditors ask for. The key is set on the secret's replication policy.",
             "The secret's encryption key cannot be revoked or audited by the organization.",
             ("Create a key and grant the Secret Manager service agent "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter.",
              "Recreate the secret with --kms-key-name=<KMS_KEY> and add its versions.",
              "Scope to secrets whose classification requires it."),
             "secrets", "list Secret Manager secrets"),
    G.define("GCP-PUBSUB-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud pubsub topics remove-iam-policy-binding <TOPIC> --member=allUsers --role=<ROLE>",
             "The Pub/Sub topic's IAM policy grants a role to allUsers or allAuthenticatedUsers. "
             "A public subscriber reads every message the organization's systems publish; a "
             "public publisher injects messages that downstream consumers trust. Event "
             "streams carry orders, user events and credentials in transit, so a public "
             "topic is both a data leak and an injection point.",
             "Anyone can read or inject the topic's messages.",
             ("Read the policy: gcloud pubsub topics get-iam-policy <TOPIC>.",
              "Remove the public member.",
              "Review consumers for messages from unknown publishers."),
             "pubsub_topic_iam", "read the IAM policies of topics"),
    G.define("GCP-PUBSUB-02", SECTION, "LOW", G.AT_REST,
             "gcloud pubsub topics update <TOPIC> --topic-encryption-key=<KMS_KEY>",
             "The Pub/Sub topic has no customer-managed encryption key. Messages at rest in "
             "the topic's storage are encrypted with Google-managed keys only, so the "
             "organization cannot revoke or audit the key. For streams carrying regulated "
             "data a CMEK is the expected control.",
             "Messages at rest cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the topic's region and grant the Pub/Sub service agent the "
              "encrypter/decrypter role.",
              "Set it: gcloud pubsub topics update <TOPIC> --topic-encryption-key=<KMS_KEY>.",
              "Scope to topics whose classification requires it."),
             "pubsub_topics", "list Pub/Sub topics"),
    G.define("GCP-AR-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud artifacts repositories remove-iam-policy-binding <REPO> --location=<LOC> "
             "--member=allUsers --role=roles/artifactregistry.reader",
             "The Artifact Registry repository's IAM policy grants a role to allUsers or "
             "allAuthenticatedUsers. With reader, every image and package in it, and the "
             "secrets baked into them, can be pulled by anyone; with writer, anyone can push "
             "an image that the organization's deployments will pull and run. Public "
             "registries are a supply-chain exposure in both directions.",
             "Anyone can pull the organization's artifacts, or push ones it will run.",
             ("Read the policy: gcloud artifacts repositories get-iam-policy <REPO> --location=<LOC>.",
              "Remove the public member.",
              "If public distribution is intended, use a dedicated repository holding nothing "
              "else and no secrets."),
             "artifact_repo_iam", "read the IAM policies of repositories"),
    G.define("GCP-REDIS-01", SECTION, "HIGH", G.SHARED_CRED,
             "gcloud redis instances update <INSTANCE> --region=<REGION> --enable-auth",
             "The Memorystore for Redis instance has AUTH disabled. Redis accepts any "
             "connection from the VPC without a credential, so every workload (and every "
             "attacker who reaches the network) can read, modify or flush the cache, which "
             "commonly holds sessions and tokens. AUTH is the only authentication Redis "
             "offers and it is off by default.",
             "Anyone on the network can read and alter the cache.",
             ("Enable AUTH: gcloud redis instances update <INSTANCE> --region=<REGION> --enable-auth.",
              "Distribute the AUTH string through Secret Manager to the clients.",
              "Enable in-transit encryption as well (GCP-REDIS-02)."),
             "redis_instances", "list Memorystore for Redis instances"),
    G.define("GCP-REDIS-02", SECTION, "MEDIUM", G.IN_TRANSIT,
             "gcloud redis instances create <INSTANCE> --region=<REGION> "
             "--transit-encryption-mode=SERVER_AUTHENTICATION",
             "The Memorystore for Redis instance does not encrypt connections in transit. "
             "Sessions, tokens and cached data cross the VPC in the clear, readable by any "
             "workload that can observe the traffic. In-transit encryption is set at "
             "creation and cannot be enabled afterwards.",
             "Cached data and credentials cross the network unencrypted.",
             ("Create a replacement instance with --transit-encryption-mode=SERVER_AUTHENTICATION.",
              "Point clients at it with TLS and the server CA.",
              "Delete the unencrypted instance."),
             "redis_instances", "list Memorystore for Redis instances"),
    G.define("GCP-DATAPROC-01", SECTION, "LOW", G.AT_REST,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --gce-pd-kms-key=<KMS_KEY>",
             "The Dataproc cluster's disks are encrypted with a Google-managed key only. The "
             "cluster processes the organization's datasets and spills them to its disks; a "
             "customer-managed key extends the same revocation and audit control the data "
             "stores have to the compute that processes them.",
             "The cluster's working data cannot be revoked or audited through a key the organization holds.",
             ("Create a key and grant the Compute Engine service agent the encrypter/decrypter role.",
              "Recreate the cluster with --gce-pd-kms-key=<KMS_KEY>.",
              "Scope to clusters processing regulated data."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-DATAPROC-02", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --no-address",
             "The Dataproc cluster's nodes have public IP addresses (internalIpOnly is off). "
             "Every node then exposes its Hadoop, Spark and web UI ports to whatever the "
             "firewall allows from the internet, and those interfaces have a long history of "
             "unauthenticated remote code execution. Internal-only clusters reach Google "
             "APIs through Private Google Access.",
             "Cluster nodes are directly reachable from the internet.",
             ("Recreate the cluster with --no-address (internal IP only).",
              "Enable Private Google Access on the subnet (GCP-NET-09).",
              "Use Component Gateway for the web UIs."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-SPANNER-01", SECTION, "LOW", G.AT_REST,
             "gcloud spanner databases create <DB> --instance=<INSTANCE> --kms-key=<KMS_KEY>",
             "The Spanner database is encrypted with a Google-managed key only. Spanner "
             "holds an organization's transactional system of record; a customer-managed key "
             "gives it the same revocation and audit control as the other data stores.",
             "The database cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the instance's configuration region(s).",
              "Create a replacement database with --kms-key=<KMS_KEY> and migrate.",
              "Scope to databases whose classification requires it."),
             "spanner_databases", "list Spanner databases"),
    G.define("GCP-BIGTABLE-01", SECTION, "LOW", G.AT_REST,
             "gcloud bigtable clusters create <CLUSTER> --instance=<INSTANCE> --kms-key=<KMS_KEY>",
             "The Bigtable cluster is encrypted with a Google-managed key only. Bigtable holds "
             "the wide-column data behind an organization's highest-volume applications: event "
             "histories, user profiles, time series. Google encrypts it at rest, so this is a "
             "control finding: a customer-managed key lets the organization revoke access to "
             "the whole cluster by disabling the key, audit every use, and meet regulations "
             "that require customer-held keys for the data it holds.",
             "The cluster's data cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the cluster's zone region.",
              "Create a replacement cluster with --kms-key=<KMS_KEY> and migrate.",
              "Scope to clusters whose classification requires it."),
             "bigtable_clusters", "list Bigtable clusters"),
    G.define("GCP-FILESTORE-01", SECTION, "LOW", G.AT_REST,
             "gcloud filestore instances create <INSTANCE> --kms-key=<KMS_KEY>",
             "The Filestore instance is encrypted with a Google-managed key only. A file share "
             "is mounted by many VMs at once and tends to accumulate whatever those VMs "
             "write, including exports and backups. Google encrypts it at rest, so this is a "
             "control finding: a customer-managed key lets the organization revoke access to "
             "the share by disabling the key, audit every use, and meet regulations that "
             "require customer-held keys for the data on it.",
             "The share's data cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the instance's region.",
              "Create a replacement instance with --kms-key=<KMS_KEY> and copy the data.",
              "Scope to shares whose classification requires it."),
             "filestore_instances", "list Filestore instances"),
    # ── Cloud SQL beyond the flag table ─────────────────────────────────────
    G.define("GCP-SQL-36", SECTION, "LOW", G.SHARED_CRED,
             "gcloud sql instances patch <INSTANCE> --database-flags=cloudsql.iam_authentication=on"
             "  (MySQL: --database-flags=cloudsql_iam_authentication=on)",
             "The Cloud SQL instance does not enable IAM database authentication (the "
             "PostgreSQL flag cloudsql.iam_authentication, the MySQL flag "
             "cloudsql_iam_authentication), so every login to it is a database password. A "
             "password is a long-lived secret that gets copied into application configuration, "
             "CI variables and developer laptops, cannot be made to require MFA, and is revoked "
             "only by changing it everywhere at once. IAM authentication replaces it with a "
             "short-lived OAuth token minted for an IAM principal: access is granted and revoked "
             "centrally, logged in Cloud Audit Logs under the real identity, and ends when the "
             "service account or user does. CIS GCP Foundations 6.6 asks for it on every "
             "instance. SQL Server has no IAM authentication and is not judged.",
             "Every connection to the database authenticates with a copyable, non-expiring password.",
             ("Enable the flag: gcloud sql instances patch <INSTANCE> "
              "--database-flags=cloudsql.iam_authentication=on (MySQL: "
              "cloudsql_iam_authentication=on); repeat the instance's existing flags or they "
              "are cleared.",
              "Create IAM database users for the service accounts: gcloud sql users create "
              "<SA_EMAIL> --instance=<INSTANCE> --type=cloud_iam_service_account, and grant them "
              "the table privileges the application needs.",
              "Move clients to the Cloud SQL Auth Proxy or the connectors with automatic IAM "
              "authentication, then delete the password users they replaced."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-37", SECTION, "MEDIUM", G.PATCHING,
             "gcloud sql instances patch <INSTANCE> --database-version=<SUPPORTED_VERSION>",
             "The Cloud SQL instance runs a database major version whose upstream community "
             "support has ended (this module records the date for each version, from the "
             "PostgreSQL release schedule and Oracle's and Microsoft's lifecycle policies). "
             "Upstream no longer publishes security fixes for it: a vulnerability disclosed in "
             "the engine stays exploitable on the instance until it is upgraded, and the public "
             "exploit that follows a disclosure targets exactly the versions that cannot patch. "
             "Cloud SQL keeps such instances running under its own extended support at extra "
             "cost, which is a runway, not a fix. The date is judged against the snapshot's "
             "collection time, so a replayed scan gives the same answer.",
             "Engine vulnerabilities disclosed from now on are never fixed on this instance.",
             ("Read the target version's compatibility notes and run the engine's pre-upgrade "
              "checks against a clone.",
              "Take an on-demand backup, then upgrade in place: gcloud sql backups create "
              "--instance=<INSTANCE> && gcloud sql instances patch <INSTANCE> "
              "--database-version=<SUPPORTED_VERSION>.",
              "Run the application's tests against the upgraded instance and re-run the scan."),
             "sql_instances", "list Cloud SQL instances"),
    G.define("GCP-SQL-38", SECTION, "LOW", G.IN_TRANSIT,
             "gcloud sql ssl server-ca-certs create --instance=<INSTANCE> && "
             "gcloud sql ssl server-ca-certs rotate --instance=<INSTANCE>",
             f"The Cloud SQL instance's server CA certificate has expired or expires within "
             f"{SQL_CA_WARN_DAYS} days. Clients that verify the server (sslMode VERIFY_CA, or a "
             "driver configured with the CA bundle) stop connecting the moment it expires, and "
             "the on-call fix under pressure is usually to turn verification off rather than to "
             "rotate the certificate, after which the connection can be intercepted by anyone "
             "able to answer for the instance's address. Rotation is a two-step operation "
             "(create the next CA, distribute it to every client, then rotate) that cannot be "
             "done safely inside an outage window. The expiry is judged against the snapshot's "
             "collection time.",
             "Verified TLS connections fail at expiry, and the usual recovery is to stop verifying.",
             ("Create the next server CA: gcloud sql ssl server-ca-certs create --instance=<INSTANCE>.",
              "Distribute the new CA to every client's trust store: gcloud sql ssl server-ca-certs "
              "list --instance=<INSTANCE> --format='value(cert)'.",
              "Rotate: gcloud sql ssl server-ca-certs rotate --instance=<INSTANCE>, then confirm "
              "the clients still verify."),
             "sql_instances", "list Cloud SQL instances"),
    # ── BigQuery, KMS, secrets ──────────────────────────────────────────────
    G.define("GCP-BQ-04", SECTION, "MEDIUM", G.SHARED_CRED,
             "bq update --source dataset.json <PROJECT>:<DATASET>  # remove the gmail.com / "
             "googlegroups.com entries (bq ships with the SDK: gcloud components install bq)",
             "The BigQuery dataset's access list grants a role to a consumer account (gmail.com "
             "or another public identity provider) or to a public Google Group "
             "(googlegroups.com) rather than to an identity in the organization's own Cloud "
             "Identity or Workspace domain. The organization's password policy, MFA "
             "enforcement, session controls and offboarding do not apply to that identity: "
             "when the person leaves, the account keeps its access; when it is phished, the "
             "organization cannot reset it; a googlegroups.com group's membership is managed "
             "by whoever owns the group, outside the organization entirely. Analytical datasets "
             "concentrate the personal and financial data an organization holds, so this is the "
             "dataset-level form of the hierarchy finding GCP-IAM-04.",
             "An identity outside every organizational control can query the dataset.",
             ("List the entries: bq show --format=prettyjson <PROJECT>:<DATASET>, and note each "
              "userByEmail, groupByEmail or iamMember outside the organization's domains.",
              "Move the grant to a Cloud Identity user or an organization-owned group, remove the "
              "consumer entry and update: bq update --source dataset.json <PROJECT>:<DATASET>.",
              "Enforce the iam.allowedPolicyMemberDomains organization policy so a consumer "
              "account cannot be bound again."),
             "bq_datasets", "list BigQuery datasets"),
    G.define("GCP-KMS-03", SECTION, "LOW", G.LEAST_PRIV,
             "gcloud kms keys remove-iam-policy-binding <KEY> --keyring=<RING> --location=<LOC> "
             "--member=<MEMBER> --role=roles/cloudkms.cryptoKeyEncrypterDecrypter",
             f"More than {KMS_MAX_KEY_USERS} principals hold a role that USES the Cloud KMS key "
             "(encrypt, decrypt, sign or verify), or an entire domain does. Every one of them "
             "can decrypt whatever the key protects, so the key's effective blast radius is the "
             "union of all those identities' compromise paths: a leaked service-account key, a "
             "phished user, a workload with a remote-code-execution bug. Google's Security "
             "Health Analytics flags a key with more than three users for this reason, and the "
             "usual cause is one key shared across applications that should each have their "
             "own. A group or a domain counts once here but may expand to many people; the "
             "finding names every member it counted.",
             "Compromise of any one of several identities decrypts everything under the key.",
             ("Read the policy: gcloud kms keys get-iam-policy <KEY> --keyring=<RING> --location=<LOC>.",
              "Give each application its own key and move its grant there; remove the shared "
              "grants: gcloud kms keys remove-iam-policy-binding <KEY> --keyring=<RING> "
              "--location=<LOC> --member=<MEMBER> --role=<ROLE>.",
              "Prefer granting the consuming service's service agent over human users, and "
              "re-run the scan."),
             "kms_key_iam", "read the IAM policies of KMS keys"),
    G.define("GCP-SEC-04", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud secrets remove-iam-policy-binding <SECRET> --member=domain:<DOMAIN> --role=<ROLE>",
             "The Secret Manager secret's IAM policy grants a role to an entire domain (a "
             "domain: member) or to a consumer account or public Google Group (gmail.com, "
             "googlegroups.com and the like). A domain grant gives every identity the "
             "organization will ever create, contractors included, the right to read the "
             "credential; a consumer identity sits outside the organization's MFA, offboarding "
             "and audit controls altogether. A secret is the one resource whose read is itself "
             "the breach: the database password, API key or private key it holds is copied the "
             "moment the call returns, and no later change to the binding takes the copy back.",
             "Far more identities than the consuming workload can read the credential, some of "
             "them outside the organization's control.",
             ("Read the policy: gcloud secrets get-iam-policy <SECRET>.",
              "Grant roles/secretmanager.secretAccessor to the consuming service account only and "
              "remove the wide binding: gcloud secrets remove-iam-policy-binding <SECRET> "
              "--member=<MEMBER> --role=<ROLE>.",
              "Rotate the credential the secret holds if the wide grant was ever effective, and "
              "review the secret's access logs."),
             "secret_iam", "read the IAM policies of secrets"),
    # ── Pub/Sub subscriptions ───────────────────────────────────────────────
    G.define("GCP-PUBSUB-04", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud pubsub subscriptions update <SUBSCRIPTION> --push-auth-service-account=<SA_EMAIL> "
             "--push-auth-token-audience=<AUDIENCE>",
             "The Pub/Sub push subscription delivers messages to its endpoint without an OIDC "
             "token. Pub/Sub signs nothing on a plain push, so the endpoint cannot tell a "
             "delivery from Pub/Sub apart from an HTTP POST by anyone who learns the URL, which "
             "is visible in the subscription's configuration, in logs and in client code. An "
             "attacker who finds it can inject messages that the consumer processes with the "
             "trust it extends to the organization's own publishers: fake orders, forged "
             "events, poisoned data. With push authentication Pub/Sub attaches a Google-signed "
             "OIDC token for a chosen service account and the endpoint verifies it (Cloud Run "
             "and Cloud Functions do so once the invoker role is granted to that account).",
             "Anyone who learns the endpoint URL can inject messages the consumer trusts.",
             ("Choose a service account for the subscription and grant it the invoker role on "
              "the endpoint.",
              "Attach the token: gcloud pubsub subscriptions update <SUBSCRIPTION> "
              "--push-auth-service-account=<SA_EMAIL> --push-auth-token-audience=<AUDIENCE>.",
              "Make the endpoint reject a request without a valid token, then re-run the scan."),
             "pubsub_subscriptions", "list Pub/Sub subscriptions"),
    G.define("GCP-PUBSUB-05", SECTION, "LOW", G.CONFIG,
             "gcloud pubsub subscriptions update <SUBSCRIPTION> --dead-letter-topic=<DLQ_TOPIC> "
             "--max-delivery-attempts=5",
             "The Pub/Sub subscription has no dead-letter topic. A message the subscriber cannot "
             "process (malformed, oversized, or crafted to crash the handler) is redelivered "
             "until the retention period expires, up to seven days; on an ordered subscription "
             "it blocks every message behind it, and on an unordered one it consumes the "
             "subscriber's capacity on every retry. A single poison message is therefore a "
             "denial of service against the pipeline, and because the message is eventually "
             "dropped rather than kept, the evidence of what caused the outage is lost with it. "
             "A dead-letter topic caps the attempts and parks the message where it can be "
             "examined.",
             "One unprocessable message stalls or starves the pipeline and is then lost without a trace.",
             ("Create a dead-letter topic; grant the Pub/Sub service agent publisher on it and "
              "subscriber on the source subscription.",
              "Set the policy: gcloud pubsub subscriptions update <SUBSCRIPTION> "
              "--dead-letter-topic=<DLQ_TOPIC> --max-delivery-attempts=5.",
              "Alert on the dead-letter topic's backlog and re-run the scan."),
             "pubsub_subscriptions", "list Pub/Sub subscriptions"),
    # ── Artifact Registry ───────────────────────────────────────────────────
    G.define("GCP-AR-02", SECTION, "LOW", G.AT_REST,
             "gcloud artifacts repositories create <REPO> --location=<LOC> "
             "--repository-format=<FORMAT> --kms-key=<KMS_KEY>",
             "The Artifact Registry repository is encrypted with a Google-managed key only. "
             "Images and packages embed configuration, and too often credentials, from the "
             "build that produced them; a customer-managed key lets the organization revoke "
             "access to every layer and package in the repository by disabling the key, audit "
             "each decryption, and meet regulations that require customer-held keys for the "
             "artifacts it ships. Google encrypts the repository at rest regardless, so this is "
             "a control finding; the key is set at creation and cannot be added to an existing "
             "repository.",
             "The organization cannot revoke or audit the key protecting its build artifacts.",
             ("Create a key in the repository's location and grant the Artifact Registry service "
              "agent roles/cloudkms.cryptoKeyEncrypterDecrypter.",
              "Create a replacement repository with --kms-key=<KMS_KEY> and copy the artifacts "
              "across (gcloud artifacts docker tags list, then a registry copy).",
              "Repoint the deployments and delete the unencrypted repository."),
             "artifact_repos", "list Artifact Registry repositories"),
    G.define("GCP-AR-03", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud artifacts repositories set-cleanup-policies <REPO> --location=<LOC> "
             "--policy=<POLICY_FILE> --no-dry-run",
             "The Artifact Registry repository has no cleanup policy that deletes anything "
             "(none is set, none has a DELETE action, or the policies run in dry-run mode). "
             "Every image or package ever pushed stays pullable, so a deployment can be rolled "
             "back, by mistake or by an attacker with deploy rights, to a version with "
             "vulnerabilities fixed long ago, and a vulnerability scanner reports the backlog "
             "forever. A cleanup policy that keeps the recent versions and deletes untagged or "
             "superseded ones bounds what can be deployed to what is still maintained. Remote "
             "and virtual repositories hold no artifacts of their own and are not judged.",
             "Superseded, vulnerable artifact versions remain deployable indefinitely.",
             ("Write a policy that keeps the recent tagged versions and deletes untagged ones "
              "older than a chosen age.",
              "Apply it: gcloud artifacts repositories set-cleanup-policies <REPO> --location=<LOC> "
              "--policy=<POLICY_FILE> --no-dry-run (rehearse with --dry-run first).",
              "Confirm the deletions in the repository's audit logs and re-run the scan."),
             "artifact_repos", "list Artifact Registry repositories"),
    G.define("GCP-AR-04", SECTION, "MEDIUM", G.INTEGRITY,
             "gcloud artifacts repositories update <REPO> --location=<LOC> --immutable-tags",
             "The Docker-format Artifact Registry repository allows tags to be moved. A "
             "deployment that pulls an image by tag (v1.2.3, prod) trusts the tag to name one "
             "image, but anyone with roles/artifactregistry.writer can re-point it to a "
             "different image, and every cluster that pulls the tag then runs the attacker's "
             "code with no change to any manifest, pipeline or policy that referenced it. "
             "Immutable tags bind a tag to one digest forever, so a substitution needs a "
             "visible new tag and a manifest change, and a tag in an audit log always means "
             "the same bytes. Only Docker-format repositories carry the setting; other formats "
             "are not judged.",
             "A tag a deployment trusts can be silently re-pointed to a different image.",
             ("Enable immutable tags: gcloud artifacts repositories update <REPO> --location=<LOC> "
              "--immutable-tags.",
              "Change pipelines that re-push a fixed tag (latest, prod) to push a new tag or to "
              "deploy by digest.",
              "Pin digests in deployments where the platform allows, and re-run the scan."),
             "artifact_repos", "list Artifact Registry repositories"),
    # ── Memorystore, Dataproc, Spanner ──────────────────────────────────────
    G.define("GCP-REDIS-03", SECTION, "MEDIUM", G.PATCHING,
             "gcloud redis instances upgrade <INSTANCE> --region=<REGION> --redis-version=redis_7_2",
             "The Memorystore for Redis instance runs a Redis version below 6. Redis 5 and "
             "earlier are past upstream end of life (the Redis project maintains the latest two "
             "major lines), so vulnerabilities disclosed in the server since then are not fixed "
             "in them, and Redis has had remote-code-execution bugs reachable from any client "
             "that can connect. Redis 6 also introduced access control lists, which let a cache "
             "enforce per-client command and key restrictions instead of one shared AUTH string "
             "for everything. Memorystore upgrades the version in place with a brief disconnect.",
             "Known Redis vulnerabilities stay exploitable from the network the instance is on.",
             ("Check the client libraries against Redis 7.",
              "Upgrade: gcloud redis instances upgrade <INSTANCE> --region=<REGION> "
              "--redis-version=redis_7_2 (clients reconnect during the upgrade).",
              "Adopt ACL users per client where the application supports it, and re-run the scan."),
             "redis_instances", "list Memorystore for Redis instances"),
    G.define("GCP-DATAPROC-03", SECTION, "MEDIUM", G.SHARED_CRED,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --enable-kerberos "
             "--kerberos-root-principal-password-uri=<GCS_URI> --kerberos-kms-key=<KMS_KEY>",
             "The Dataproc cluster does not run Hadoop secure mode (Kerberos). Without it HDFS, "
             "YARN and the Hive metastore accept whatever username a client asserts: any "
             "process on the cluster's network can submit a job, read any file in HDFS and "
             "impersonate any user, because Hadoop's simple authentication is a self-declared "
             "identity, not a credential. The cluster's VM service account then becomes the "
             "effective identity for everything a connected attacker does against Cloud Storage "
             "and BigQuery. Kerberos makes every Hadoop RPC authenticate, with encryption "
             "between the daemons, and is enabled at creation.",
             "Anyone who reaches the cluster network can run jobs and read HDFS as any user.",
             ("Store the Kerberos root principal password in Cloud Storage, encrypted with a KMS "
              "key the cluster's service account can use.",
              "Recreate the cluster with --enable-kerberos "
              "--kerberos-root-principal-password-uri=<GCS_URI> --kerberos-kms-key=<KMS_KEY>.",
              "Issue principals or keytabs to the clients and jobs that connect, and re-run the scan."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-DATAPROC-04", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --service-account=<SA_EMAIL>",
             "The Dataproc cluster runs as the Compute Engine default service account, either "
             "named explicitly or because none was given (Dataproc uses the default when no "
             "account is named). Google grants that account roles/editor on the project unless "
             "an organization policy stops it, so every job on the cluster, and every user who "
             "can submit one, can read and modify most resources in the project. Dataproc is "
             "multi-user by design, which makes the cluster's identity the widest shared "
             "credential in the project. A dedicated service account with the storage and "
             "BigQuery grants the jobs need bounds what a job, or a compromised worker, can reach.",
             "Every job on the cluster inherits broad project-wide permissions.",
             ("Create a service account with roles/dataproc.worker and the data grants the jobs need.",
              "Recreate the cluster with --service-account=<SA_EMAIL> (the account cannot be "
              "changed on a running cluster).",
              "Remove roles/editor from the default service account, or enforce "
              "iam.automaticIamGrantsForDefaultServiceAccounts."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-DATAPROC-05", SECTION, "LOW", G.INTEGRITY,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --shielded-secure-boot "
             "--shielded-vtpm --shielded-integrity-monitoring",
             "The Dataproc cluster's VMs are not Shielded VMs with Secure Boot, vTPM and "
             "integrity monitoring all enabled. Without Secure Boot a boot-level implant (a "
             "modified kernel or bootloader planted through a compromised job or image) runs on "
             "every restart with no signature check; without the vTPM and integrity monitoring "
             "there is no measured boot to detect that it happened. Cluster nodes run untrusted "
             "user code by design, so they are the VMs most likely to be tampered with and the "
             "ones where a persistent implant has the widest reach into the organization's "
             "data. The setting is applied at creation.",
             "A boot-level compromise of a worker survives restarts undetected.",
             ("Recreate the cluster with --shielded-secure-boot --shielded-vtpm "
              "--shielded-integrity-monitoring.",
              "Enforce compute.requireShieldedVm so a new cluster cannot opt out.",
              "Alert on integrity-monitoring failures in Cloud Logging."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-DATAPROC-07", SECTION, "MEDIUM", G.PATCHING,
             "gcloud dataproc clusters create <CLUSTER> --region=<REGION> --image-version=2.2",
             "The Dataproc cluster runs a 1.x image. Dataproc 1.x images are past their end of "
             "support: Google no longer publishes sub-minor releases for them, so the operating-"
             "system packages, Hadoop, Spark and Hive they ship carry every vulnerability "
             "disclosed since the last release, and Security Health Analytics reports the "
             "cluster as running an outdated image. A cluster that executes user-submitted jobs "
             "is exactly where an unpatched execution engine matters, because a job that "
             "exploits the engine runs as the cluster's service account. The image is fixed at "
             "creation; the fix is a new cluster on a supported 2.x image.",
             "The cluster's OS and data-processing stack receive no security updates.",
             ("Check the jobs against the Spark and Hadoop versions of the target 2.x image.",
              "Recreate the cluster with --image-version=2.2 (or the latest supported line) and "
              "move the jobs.",
              "Delete the 1.x cluster and re-run the scan."),
             "dataproc_clusters", "list Dataproc clusters"),
    G.define("GCP-SPANNER-02", SECTION, "LOW", G.CONFIG,
             "gcloud spanner databases update <DATABASE> --instance=<INSTANCE> --enable-drop-protection",
             "The Spanner database has drop protection off. One DropDatabase call, from a "
             "mistaken script, a misdirected infrastructure-as-code destroy or a compromised "
             "identity with spanner.databases.drop, removes the database, and it is recoverable "
             "afterwards only if a backup or point-in-time window exists. Drop protection makes "
             "the call fail until a second deliberate change clears the flag, which is a cheap "
             "gate on the single most destructive action available against an organization's "
             "transactional system of record. It is a database-level setting and can be "
             "enabled on a running database.",
             "The database can be dropped in one API call.",
             ("Enable it: gcloud spanner databases update <DATABASE> --instance=<INSTANCE> "
              "--enable-drop-protection.",
              "Apply it to every production database, with backups and point-in-time recovery "
              "alongside.",
              "Re-run the scan."),
             "spanner_databases", "list Spanner databases"),
    # ── Cloud Composer ──────────────────────────────────────────────────────
    G.define("GCP-COMPOSER-01", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud composer environments create <ENV> --location=<LOC> --enable-private-environment",
             "The Cloud Composer environment is not a private IP environment. Its GKE nodes and "
             "its Cloud SQL metadata database then carry public addresses, and the Airflow "
             "workers, which run arbitrary DAG code with the environment's service account, "
             "are reachable from the internet to the extent the firewall allows. Composer "
             "environments are a favourite pivot: a DAG author can run any code, the service "
             "account typically holds broad data permissions, and the components expose "
             "management ports. A private environment keeps every component on internal "
             "addresses and reaches Google APIs through Private Google Access. The setting is "
             "applied at creation for Composer 1 and 2.",
             "The orchestration cluster that runs privileged DAG code has internet-facing addresses.",
             ("Create a replacement environment with --enable-private-environment (and "
              "--enable-private-endpoint for the GKE control plane).",
              "Enable Private Google Access on the subnet and move the DAGs, connections and "
              "variables across.",
              "Delete the public environment and re-run the scan."),
             "composer_environments", "list Cloud Composer environments"),
    G.define("GCP-COMPOSER-02", SECTION, "MEDIUM", G.NETWORK,
             "gcloud composer environments update <ENV> --location=<LOC> "
             "--update-web-server-allow-ip=ip_range=<CIDR>,description=<WHO>",
             "The Cloud Composer environment's Airflow web server accepts connections from every "
             "IP address: its network access control is unset (Composer applies no restriction "
             "when it is unspecified) or lists a range that covers the internet. The web server "
             "sits behind Identity-Aware Proxy, so the access control is the layer in front of "
             "authentication, and it is what keeps a leaked session cookie, a phished account or "
             "an IAP misconfiguration from being usable from anywhere. The Airflow UI can "
             "trigger DAGs, edit variables and connections (which hold credentials) and read "
             "task logs, so it is an administrative console for everything the environment "
             "can reach.",
             "The Airflow administrative UI is reachable from any address on the internet.",
             ("List the ranges operators actually connect from (corporate egress, VPN).",
              "Replace the open range: gcloud composer environments update <ENV> --location=<LOC> "
              "--update-web-server-allow-ip=ip_range=<CIDR>,description=<WHO> (repeat the flag "
              "per range; the update replaces the list).",
              "Re-run the scan."),
             "composer_environments", "list Cloud Composer environments"),
    G.define("GCP-COMPOSER-03", SECTION, "LOW", G.AT_REST,
             "gcloud composer environments create <ENV> --location=<LOC> --kms-key=<KMS_KEY>",
             "The Cloud Composer environment is encrypted with Google-managed keys only. The "
             "environment's Cloud SQL metadata database holds Airflow connections and "
             "variables, which are credentials to every system the DAGs touch, and its bucket "
             "holds the DAG code and task logs. Google encrypts them at rest regardless, so this "
             "is a control finding: a customer-managed key lets the organization revoke access "
             "to all of it by disabling the key, audit each decryption, and meet regulations "
             "that require customer-held keys. The key is set at creation and covers the "
             "database, the bucket, the disks and the Pub/Sub topics the environment uses.",
             "The organization cannot revoke or audit the key protecting Airflow's stored credentials.",
             ("Create a key in the environment's region and grant the Composer, GKE, Compute, "
              "Cloud SQL, Storage, Pub/Sub and Artifact Registry service agents "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter.",
              "Create a replacement environment with --kms-key=<KMS_KEY> and migrate the DAGs.",
              "Scope this to environments whose data classification requires it."),
             "composer_environments", "list Cloud Composer environments"),
    G.define("GCP-COMPOSER-04", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud composer environments create <ENV> --location=<LOC> --service-account=<SA_EMAIL>",
             "The Cloud Composer environment runs as the Compute Engine default service account "
             "(named, or implied because none was given). Google grants that account "
             "roles/editor on the project unless an organization policy stops it, and every "
             "DAG in the environment runs with it: a DAG author, or anyone who can write to the "
             "DAGs bucket, can read and modify most resources in the project. Composer is the "
             "service most organizations use to move data between every other service, so its "
             "identity is the one whose breadth matters most. A dedicated service account with "
             "roles/composer.worker and the specific data grants the DAGs need bounds it.",
             "Every DAG, and everyone who can author one, holds broad project-wide permissions.",
             ("Create a service account with roles/composer.worker and the data grants the DAGs need.",
              "Create a replacement environment with --service-account=<SA_EMAIL> (the account "
              "cannot be changed afterwards) and migrate the DAGs.",
              "Remove roles/editor from the default service account, or enforce "
              "iam.automaticIamGrantsForDefaultServiceAccounts."),
             "composer_environments", "list Cloud Composer environments"),
    G.define("GCP-COMPOSER-06", SECTION, "MEDIUM", G.PATCHING,
             "gcloud composer environments create <ENV> --location=<LOC> "
             "--image-version=composer-3-airflow-2",
             "The Cloud Composer environment runs a Composer 1 image. Cloud Composer 1 is past "
             "its end of support: Google no longer publishes Composer 1 images, so the Airflow "
             "version, the Python dependencies and the GKE and OS layers the environment runs "
             "stay at their last release and carry every vulnerability disclosed since. "
             "Composer 1 environments also run Airflow on a customer-project GKE cluster with "
             "the older networking model, which widens the surface the newer releases removed. "
             "The image version is fixed at creation; the fix is a new Composer 2 or 3 "
             "environment and a DAG migration.",
             "Airflow and the environment's underlying stack receive no security updates.",
             ("Check the DAGs against Airflow 2 (the Composer 1 to 2 migration guide lists the "
              "breaking changes).",
              "Create a replacement environment with --image-version=composer-3-airflow-2 (or a "
              "composer-2 image) and migrate the DAGs, connections and variables.",
              "Delete the Composer 1 environment and re-run the scan."),
             "composer_environments", "list Cloud Composer environments"),
]


def _labels_define(cid: str, noun: str, family: str, why: str, remediation: str,
                   apply_step: str):
    return G.define(
        cid, SECTION, "LOW", G.INVENTORY, remediation,
        f"The {noun} carries no user-set labels. Labels are how an organization records which "
        f"application and team a resource belongs to; without them a finding on the {noun} can "
        f"be attributed to nothing but the project it sits in, and a project is not an owner. "
        f"In this platform the tag-selector tier of ownership attribution reads labels, so an "
        f"unlabelled {noun} falls through to the whole-account bucket and its findings are "
        f"routed to no one; the same gap hides it from cost allocation, from data-"
        f"classification inventories and from incident response, which asks first what the "
        f"resource holds and whose it is. Labels Google writes itself (goog-*) do not count.",
        f"Findings on the {noun} cannot be routed to an owner, and what it holds is unclassified.",
        ("Agree a label schema (owner, application, environment, data classification).",
         apply_step,
         "Register the selector in the application registry so attribution picks the resource up."),
        family, why)


_D += [
    _labels_define("GCP-SQL-39", "Cloud SQL instance", "sql_instances", "list Cloud SQL instances",
                   "gcloud sql instances patch <INSTANCE> --update-labels=owner=<TEAM>,env=<ENV>",
                   "Apply it: gcloud sql instances patch <INSTANCE> "
                   "--update-labels=owner=<TEAM>,env=<ENV>,data=<CLASS>."),
    _labels_define("GCP-BQ-05", "BigQuery dataset", "bq_datasets", "list BigQuery datasets",
                   "bq update --set_label owner:<TEAM> --set_label env:<ENV> <PROJECT>:<DATASET>  "
                   "(bq ships with the SDK: gcloud components install bq)",
                   "Apply it: bq update --set_label owner:<TEAM> --set_label env:<ENV> "
                   "<PROJECT>:<DATASET>."),
    _labels_define("GCP-PUBSUB-03", "Pub/Sub topic", "pubsub_topics", "list Pub/Sub topics",
                   "gcloud pubsub topics update <TOPIC> --update-labels=owner=<TEAM>,env=<ENV>",
                   "Apply it: gcloud pubsub topics update <TOPIC> --update-labels=owner=<TEAM>,env=<ENV>."),
    _labels_define("GCP-DATAPROC-06", "Dataproc cluster", "dataproc_clusters", "list Dataproc clusters",
                   "gcloud dataproc clusters update <CLUSTER> --region=<REGION> "
                   "--update-labels=owner=<TEAM>,env=<ENV>",
                   "Apply it: gcloud dataproc clusters update <CLUSTER> --region=<REGION> "
                   "--update-labels=owner=<TEAM>,env=<ENV>."),
    _labels_define("GCP-COMPOSER-05", "Cloud Composer environment", "composer_environments",
                   "list Cloud Composer environments",
                   "gcloud composer environments update <ENV> --location=<LOC> "
                   "--update-labels=owner=<TEAM>,env=<ENV_NAME>",
                   "Apply it: gcloud composer environments update <ENV> --location=<LOC> "
                   "--update-labels=owner=<TEAM>,env=<ENV_NAME>."),
]
for _cid, (_engine, _flag, _want) in _SQL_FLAGS.items():
    _wanted = _FLAG_ACCEPTS.get(_flag) or (
        "set to a value" if _want is None else "unset" if _want == "unset" else f"'{_want}'")
    if _flag in _FLAG_NOISE:
        _why = (f"Cloud SQL exposes a fixed set of engine flags; this one, when on, writes "
                f"per-statement parser, planner or executor statistics (or, for log_hostname, "
                f"the result of a DNS lookup on every connection) into the PostgreSQL log. The "
                f"volume slows the instance and buries the connection, disconnection and error "
                f"entries an investigation needs, which is why the earlier CIS editions and the "
                f"CSPM catalogues ask for it to be off. ")
    elif _flag in _FLAG_EVENT:
        _why = (f"Cloud SQL exposes a fixed set of engine flags; this one records an event "
                f"class the engine omits by default (temporary files spilled to disk, lock "
                f"waits, checkpoints, statement durations), which is what a defender reads to "
                f"spot the abnormal query pattern of a bulk extraction or a denial of service "
                f"against the database. The earlier CIS editions asked for it and the CSPM "
                f"catalogues still do. ")
    else:
        _why = (f"Cloud SQL exposes a fixed set of engine flags, and CIS asks for this "
                f"one because the engine's default on it either weakens authentication, admits "
                f"local file reads, hides information useful to defenders, or omits a log that an "
                f"investigation needs. ")
    # Cloud SQL names this flag with a space; the command line quotes it.
    _set = (f'"--database-flags=user connections=0"' if _flag == "user connections"
            else f"--database-flags={_flag.replace(' ', '_')}={_want or '<VALUE>'}")
    _D.append(G.define(
        _cid, SECTION, "LOW", G.CONFIG,
        f"gcloud sql instances patch <INSTANCE> {_set}",
        f"A Cloud SQL {_engine.title()} instance does not set the database flag '{_flag}' "
        f"to {_wanted}. " + _why +
        f"The flag is evaluated only on the engine it belongs to; an "
        f"instance of another engine is not judged by it.",
        f"The {_engine.title()} engine runs with the weaker default for '{_flag}'.",
        (f"Set the flag: gcloud sql instances patch <INSTANCE> {_set} (existing flags "
         f"must be repeated, or they are cleared).",
         "Restart the instance where the flag requires it.",
         "Re-run the scan."),
        "sql_instances", "list Cloud SQL instances"))
DEFS = {d.id: d for d in _D}


# ── Cloud SQL ───────────────────────────────────────────────────────────────
def _ipcfg(rec: AssetRecord) -> Optional[dict]:
    return G.prop(rec, "settings", "ipConfiguration")


def _sql_public_ip(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _ipcfg(rec)
    if cfg is None:
        return "WARN", "settings.ipConfiguration not stated"
    if cfg.get("ipv4Enabled"):
        return "FAIL", "public IPv4 address enabled"
    return "PASS", "private IP only"


def _sql_open_network(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _ipcfg(rec)
    if cfg is None:
        return "WARN", "settings.ipConfiguration not stated"
    if not cfg.get("ipv4Enabled"):
        return "PASS", "no public address"
    wide = G.internet_covering([str(n.get("value") or "") for n in (cfg.get("authorizedNetworks") or [])])
    if wide:
        return "FAIL", "authorized network covers the internet: " + ", ".join(wide)
    return "PASS", "no internet-wide authorized network"


def _sql_ssl(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _ipcfg(rec)
    if cfg is None:
        return "WARN", "settings.ipConfiguration not stated"
    mode = str(cfg.get("sslMode") or "")
    if mode in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"):
        return "PASS", f"sslMode {mode}"
    if cfg.get("requireSsl"):
        return "PASS", "requireSsl on"
    return "FAIL", "unencrypted connections allowed" + (f" (sslMode {mode})" if mode else "")


def _sql_backups(rec: AssetRecord) -> Tuple[str, str]:
    b = G.prop(rec, "settings", "backupConfiguration")
    if b is None:
        return "FAIL", "no backup configuration"
    return ("PASS", "automated backups on") if b.get("enabled") else ("FAIL", "automated backups off")


def _sql_pitr(rec: AssetRecord) -> Tuple[str, str]:
    b = G.prop(rec, "settings", "backupConfiguration") or {}
    engine = str(G.prop(rec, "databaseVersion") or "").upper()
    if engine.startswith("MYSQL"):
        return ("PASS", "binary logging on") if b.get("binaryLogEnabled") else ("FAIL", "binary logging off")
    if b.get("pointInTimeRecoveryEnabled"):
        return "PASS", "point-in-time recovery on"
    return "FAIL", "point-in-time recovery off"


def _sql_deletion_protection(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "settings", "deletionProtectionEnabled")
    if v is None:
        return "FAIL", "deletion protection not set"
    return ("PASS", "deletion protection on") if v else ("FAIL", "deletion protection off")


def _sql_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "diskEncryptionConfiguration", "kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _sql_password_policy(rec: AssetRecord) -> Tuple[str, str]:
    if str(G.prop(rec, "databaseVersion") or "").upper().startswith("SQLSERVER"):
        return "PASS", "SQL Server (password policy is the engine's own; not applicable)"
    pol = G.prop(rec, "settings", "passwordValidationPolicy")
    if not pol or not pol.get("enablePasswordPolicy"):
        return "FAIL", "no password validation policy"
    return "PASS", "password validation policy on"


def _sql_ha(rec: AssetRecord) -> Tuple[str, str]:
    v = str(G.prop(rec, "settings", "availabilityType") or "")
    if not v:
        return "WARN", "availabilityType not stated"
    return ("PASS", "regional (HA)") if v == "REGIONAL" else ("FAIL", f"{v.lower()} instance")


def _flag_value(flags, name: str) -> Optional[str]:
    """The value of a database flag by case-insensitive name (the last entry wins, as Cloud
    SQL keeps one entry per flag); None when the flag is not set."""
    value = None
    for f in flags:
        if str(f.get("name") or "").lower() == name.lower():
            value = str(f.get("value") if f.get("value") is not None else "")
    return value


#: Flags whose engine default IS the wanted value, so an instance that never set them is
#: configured as CIS asks. PostgreSQL: log_min_messages=warning, log_min_error_statement=
#: error, log_error_verbosity=default, log_min_duration_statement=-1, log_hostname=off,
#: the *_stats flags off, log_temp_files=-1 is NOT 0 (so not here), log_lock_waits=off (not
#: here), log_checkpoints=on since PostgreSQL 15 but off before (not here). SQL Server:
#: external scripts enabled, cross db ownership chaining, contained database
#: authentication default off; remote access defaults ON and 3625 OFF (not here).
_DEFAULT_IS_WANTED = frozenset({
    "log_min_messages", "log_min_error_statement", "log_error_verbosity",
    "log_min_duration_statement", "log_hostname", "log_parser_stats", "log_planner_stats",
    "log_executor_stats", "log_statement_stats",
    "external scripts enabled", "cross db ownership chaining",
    "contained database authentication",
})


def _sql_flag(cid: str):
    engine, flag, want = _SQL_FLAGS[cid]

    def check(rec: AssetRecord) -> Tuple[str, str]:
        version = str(G.prop(rec, "databaseVersion") or "").upper()
        if not version.startswith(engine):
            return "PASS", f"not a {engine.title()} instance"
        settings = G.prop(rec, "settings")
        if settings is None:
            return "WARN", "settings not stated"
        # The sqladmin JSON omits an empty repeated field, so an instance with no flags
        # set has no databaseFlags key at all: absent means none, never "not stated".
        flags = settings.get("databaseFlags") or []
        value = _flag_value(flags, flag)
        if flag == "user connections":
            # CIS asks for a NON-LIMITING value: unset (the engine default) or 0 is
            # unlimited. A set value limits connections. The generic "must be set" test
            # failed the default and passed a limit of one (quality review 2026-11-20, #75).
            if value is None or str(value).strip() == "0":
                return "PASS", f"{flag} " + ("unset (unlimited)" if value is None else "=0 (unlimited)")
            return "FAIL", f"{flag}={value} limits connections"
        if want == "unset":
            return ("FAIL", f"{flag}={value}") if value is not None else ("PASS", f"{flag} unset")
        if want is None:
            return ("PASS", f"{flag}={value}") if value is not None else ("FAIL", f"{flag} not set")
        if value is None:
            if flag in _DEFAULT_IS_WANTED:
                return "PASS", f"{flag} unset (engine default is {want})"
            return "FAIL", f"{flag} not set (engine default)"
        if flag == "log_min_duration_statement":
            return ("PASS", f"{flag}={value}") if value == "-1" else ("FAIL", f"{flag}={value}")
        if flag == "log_min_messages":
            # PostgreSQL's order; CIS asks for warning or anything MORE verbose, because a
            # terser level hides the messages an investigation needs.
            ok = (value.lower() in _PG_LEVELS
                  and _PG_LEVELS.index(value.lower()) <= _PG_LEVELS.index("warning"))
            return ("PASS", f"{flag}={value}") if ok else ("FAIL", f"{flag}={value}")
        if flag == "log_min_error_statement":
            ok = (value.lower() in _PG_LEVELS
                  and _PG_LEVELS.index(value.lower()) <= _PG_LEVELS.index("error"))
            return ("PASS", f"{flag}={value}") if ok else ("FAIL", f"{flag}={value}")
        if flag == "log_error_verbosity":
            # CIS 6.2.1: DEFAULT or stricter. 'verbose' adds source file, function and line
            # to every message, which is internals for an attacker and noise for a defender.
            ok = value.lower() in ("default", "terse")
            return ("PASS", f"{flag}={value}") if ok else ("FAIL", f"{flag}={value}")
        if flag == "log_statement":
            # CIS 6.2.4: ddl is the recommendation; mod and all log at least as much. Only
            # 'none' (the engine default) records no statement at all.
            ok = value.lower() in ("ddl", "mod", "all")
            return ("PASS", f"{flag}={value}") if ok else ("FAIL", f"{flag}={value}")
        return ("PASS", f"{flag}={value}") if value.lower() == want else ("FAIL", f"{flag}={value}")
    return check


# ── BigQuery, KMS, secrets, the rest ────────────────────────────────────────
def _bq_public(rec: AssetRecord) -> Tuple[str, str]:
    access = G.prop(rec, "access")
    if access is None:
        return "WARN", "access list not stated"
    pub = []
    for a in access:
        if str(a.get("specialGroup") or "") == "allAuthenticatedUsers":
            pub.append(f"allAuthenticatedUsers as {a.get('role')}")
        if str(a.get("iamMember") or "") in G.PUBLIC_MEMBERS:
            pub.append(f"{a.get('iamMember')} as {a.get('role')}")
    if pub:
        return "FAIL", "public access: " + ", ".join(pub)
    return "PASS", "no public access entry"


def _bq_default_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "defaultEncryptionConfiguration", "kmsKeyName"):
        return "PASS", "default customer-managed key"
    return "FAIL", "no default customer-managed key"


def _bq_table_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "encryptionConfiguration", "kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _kms_rotation(rec: AssetRecord) -> Tuple[str, str]:
    purpose = str(G.prop(rec, "purpose") or "")
    if purpose and purpose != "ENCRYPT_DECRYPT":
        return "PASS", f"{purpose} key (rotation not applicable)"
    period = G.prop(rec, "rotationPeriod")
    if not period:
        return "FAIL", "no automatic rotation"
    try:
        seconds = float(str(period).rstrip("s"))
    except ValueError:
        return "WARN", f"rotationPeriod {period} not understood"
    days = seconds / 86400.0
    if days > KMS_MAX_ROTATION_DAYS:
        return "FAIL", f"rotation every {int(days)} days"
    return "PASS", f"rotation every {int(days)} days"


def _public_iam(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    pub = G.public_roles(rec.iam)
    if pub:
        return "FAIL", "public bindings: " + ", ".join(f"{m} as {r}" for r, m in pub)
    return "PASS", "no public binding"


def _kms_public_iam(rec: AssetRecord) -> Tuple[str, str]:
    """Like ``_public_iam``, except roles/cloudkms.publicKeyViewer: it serves only the PUBLIC
    half of an asymmetric key, which is public by design."""
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    pub = [(r, m) for r, m in G.public_roles(rec.iam) if r != "roles/cloudkms.publicKeyViewer"]
    if pub:
        return "FAIL", "public bindings: " + ", ".join(f"{m} as {r}" for r, m in pub)
    if G.public_roles(rec.iam):
        return "PASS", "only the public-key viewer role is public (public by design)"
    return "PASS", "no public binding"


def _secret_rotation(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "rotation", "rotationPeriod") or G.prop(rec, "rotation", "nextRotationTime"):
        return "PASS", "rotation schedule set"
    return "FAIL", "no rotation schedule"


def _secret_cmek(rec: AssetRecord) -> Tuple[str, str]:
    """Every copy of the secret's payload under a customer-managed key (R-73): with
    user-managed replication each replica carries its own key, and one replica under a
    Google-managed key holds the same bytes as the others."""
    rep = G.prop(rec, "replication") or {}
    if (rep.get("automatic") or {}).get("customerManagedEncryption"):
        return "PASS", "customer-managed key"
    replicas = [r for r in ((rep.get("userManaged") or {}).get("replicas") or [])
                if isinstance(r, dict)]
    if replicas:
        plain = [str(r.get("location") or f"replica {i + 1}")
                 for i, r in enumerate(replicas) if not r.get("customerManagedEncryption")]
        if plain:
            return "FAIL", (f"replica(s) {', '.join(plain)} of {len(replicas)} under Google-managed "
                            f"encryption only")
        return "PASS", f"customer-managed key on all {len(replicas)} replica(s)"
    return "FAIL", "Google-managed encryption only"


def _topic_cmek(rec: AssetRecord) -> Tuple[str, str]:
    return ("PASS", "customer-managed key") if G.prop(rec, "kmsKeyName") else \
        ("FAIL", "Google-managed encryption only")


def _redis_auth(rec: AssetRecord) -> Tuple[str, str]:
    # Redis AUTH is off unless the instance says otherwise, so absent is disabled.
    v = G.prop(rec, "authEnabled")
    return ("PASS", "AUTH enabled") if v else ("FAIL", "AUTH disabled")


def _redis_tls(rec: AssetRecord) -> Tuple[str, str]:
    mode = str(G.prop(rec, "transitEncryptionMode") or "")
    if not mode:
        return "WARN", "transitEncryptionMode not stated"
    return ("PASS", mode) if mode == "SERVER_AUTHENTICATION" else ("FAIL", f"transit encryption {mode}")


def _dataproc_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "config", "encryptionConfig", "gcePdKmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _dataproc_internal(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "config", "gceClusterConfig", "internalIpOnly")
    if v is None:
        return "FAIL", "internalIpOnly not set (nodes get public addresses)"
    return ("PASS", "internal IP only") if v else ("FAIL", "nodes have public addresses")


def _spanner_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "encryptionConfig", "kmsKeyName") or G.prop(rec, "encryptionConfig", "kmsKeyNames"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _bigtable_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "encryptionConfig", "kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _filestore_cmek(rec: AssetRecord) -> Tuple[str, str]:
    return ("PASS", "customer-managed key") if G.prop(rec, "kmsKeyName") else \
        ("FAIL", "Google-managed encryption only")


# ── the collection time, for the two date checks ────────────────────────────
_COLLECTED_AT = {"value": 0.0}


def _collected_at() -> float:
    return _COLLECTED_AT["value"]


def bind(snap: Snapshot) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs, so the date checks (engine
    end of support, server CA expiry) judge against the snapshot's collection time rather
    than today's."""
    _COLLECTED_AT["value"] = float(snap.collected_at or 0.0)


# ── labels, identities, versions ────────────────────────────────────────────
def _labels(*path: str) -> Callable[[AssetRecord], Tuple[str, str]]:
    """A labels check over ``path`` (``labels`` on most resources, ``settings.userLabels``
    on Cloud SQL). The API omits an empty map, so absent means none; Google's own
    ``goog-*`` labels do not count."""
    def check(rec: AssetRecord) -> Tuple[str, str]:
        labels = G.prop(rec, *path)
        if not isinstance(labels, dict) or not labels:
            return "FAIL", "no labels"
        user = sorted(k for k in labels if not str(k).startswith(_GOOGLE_LABEL_PREFIX))
        if not user:
            return "FAIL", "no user-set labels (only Google's goog-* labels)"
        return "PASS", "labels: " + ", ".join(user)
    return check


def _is_consumer(email: str) -> bool:
    return email.rsplit("@", 1)[-1].lower() in _CONSUMER_DOMAINS


def _sql_iam_auth(rec: AssetRecord) -> Tuple[str, str]:
    version = str(G.prop(rec, "databaseVersion") or "").upper()
    if not version:
        return "WARN", "databaseVersion not stated"
    if version.startswith("SQLSERVER"):
        return "PASS", "SQL Server has no IAM database authentication (not judged)"
    flag = next((f for e, f in _SQL_IAM_AUTH_FLAG.items() if version.startswith(e)), None)
    if flag is None:
        return "WARN", f"engine {version} not understood"
    settings = G.prop(rec, "settings")
    if settings is None:
        return "WARN", "settings not stated"
    flags = settings.get("databaseFlags") or []   # omitted when empty: none set
    value = _flag_value(flags, flag)
    if value is not None and value.lower() == "on":
        return "PASS", f"{flag}=on"
    return "FAIL", (f"{flag} not set" if value is None else f"{flag}={value}") + \
        " (password authentication only)"


def _sql_version_eol(rec: AssetRecord) -> Tuple[str, str]:
    version = str(G.prop(rec, "databaseVersion") or "").upper()
    if not version:
        return "WARN", "databaseVersion not stated"
    key = next((k for k in sorted(_SQL_UPSTREAM_EOL, key=len, reverse=True)
                if version.startswith(k)), None)
    if key is None:
        return "WARN", f"{version} is not in the upstream support table"
    collected = _collected_at()
    if not collected:
        return "WARN", "collection time unknown; support status not judged"
    eol = _SQL_UPSTREAM_EOL[key]
    past = G.age_days(eol + "T00:00:00Z", collected)
    if past is None:
        return "WARN", f"end-of-support date {eol} not understood"
    if past > 0:
        return "FAIL", f"{key} upstream support ended {eol}"
    return "PASS", f"{key} supported upstream until {eol}"


def _sql_server_ca(rec: AssetRecord) -> Tuple[str, str]:
    expiry = G.prop(rec, "serverCaCert", "expirationTime")
    if not expiry:
        return "WARN", "serverCaCert.expirationTime not stated"
    collected = _collected_at()
    if not collected:
        return "WARN", "collection time unknown; expiry not judged"
    past = G.age_days(str(expiry), collected)
    if past is None:
        return "WARN", f"expirationTime {expiry} not understood"
    left = -past
    if left < 0:
        return "FAIL", f"server CA certificate expired {int(-left)} days ago"
    if left <= SQL_CA_WARN_DAYS:
        return "FAIL", f"server CA certificate expires in {int(left)} days"
    return "PASS", f"server CA certificate valid for {int(left)} more days"


def _bq_consumer_identities(rec: AssetRecord) -> Tuple[str, str]:
    access = G.prop(rec, "access")
    if access is None:
        return "WARN", "access list not stated"
    bad = []
    for a in access:
        role = a.get("role")
        for key in ("userByEmail", "groupByEmail"):
            email = str(a.get(key) or "")
            if email and _is_consumer(email):
                bad.append(f"{email} as {role}")
        member = str(a.get("iamMember") or "")
        if member.startswith(("user:", "group:")) and _is_consumer(G.member_email(member)):
            bad.append(f"{member} as {role}")
        domain = str(a.get("domain") or "").lower()
        if domain in _CONSUMER_DOMAINS:
            bad.append(f"domain {domain} as {role}")
    if bad:
        return "FAIL", "consumer identities: " + ", ".join(bad)
    return "PASS", "every identity is in a non-consumer domain"


def _kms_key_users(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    users = sorted({m for r, m, _c in bindings(rec.iam) if r in _KMS_USE_ROLES})
    unbounded = [m for m in users if m.startswith("domain:") or G.is_public(m)]
    if unbounded:
        return "FAIL", "an unbounded set of principals can use the key: " + ", ".join(unbounded)
    if len(users) > KMS_MAX_KEY_USERS:
        return "FAIL", f"{len(users)} principals can use the key: " + ", ".join(users)
    return "PASS", f"{len(users)} principal(s) can use the key"


def _secret_wide_grant(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = []
    for role, member, _c in bindings(rec.iam):
        if member.startswith("domain:"):
            bad.append(f"{member} as {role}")
        elif member.startswith(("user:", "group:")) and _is_consumer(G.member_email(member)):
            bad.append(f"{member} as {role}")
    if bad:
        return "FAIL", "wide or consumer grants: " + ", ".join(sorted(bad))
    return "PASS", "no domain-wide or consumer-account binding"


# ── Pub/Sub subscriptions ───────────────────────────────────────────────────
def _sub_push_auth(rec: AssetRecord) -> Tuple[str, str]:
    push = G.prop(rec, "pushConfig") or {}
    if not push.get("pushEndpoint"):
        return "PASS", "no push endpoint (pull or export subscription)"
    if (push.get("oidcToken") or {}).get("serviceAccountEmail"):
        return "PASS", "push deliveries carry an OIDC token"
    return "FAIL", "push endpoint receives unauthenticated deliveries"


def _sub_dead_letter(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "deadLetterPolicy", "deadLetterTopic"):
        return "PASS", "dead-letter topic set"
    return "FAIL", "no dead-letter topic"


# ── Artifact Registry ───────────────────────────────────────────────────────
def _repo_cmek(rec: AssetRecord) -> Tuple[str, str]:
    return ("PASS", "customer-managed key") if G.prop(rec, "kmsKeyName") else \
        ("FAIL", "Google-managed encryption only")


def _repo_cleanup(rec: AssetRecord) -> Tuple[str, str]:
    # The API omits the enum's first value, so an absent mode is a standard repository.
    mode = str(G.prop(rec, "mode") or "STANDARD_REPOSITORY")
    if mode != "STANDARD_REPOSITORY":
        return "PASS", f"{mode.lower().replace('_', ' ')} holds no artifacts of its own (not judged)"
    policies = G.prop(rec, "cleanupPolicies") or {}
    rows = list(policies.values()) if isinstance(policies, dict) else list(policies)
    deleting = [p for p in rows if str((p or {}).get("action") or "").upper() == "DELETE"]
    if not deleting:
        return "FAIL", "no cleanup policy deletes anything" if rows else "no cleanup policy"
    if G.prop(rec, "cleanupPolicyDryRun"):
        return "FAIL", f"{len(deleting)} deleting cleanup polic(y/ies), all in dry-run mode"
    return "PASS", f"{len(deleting)} deleting cleanup polic(y/ies)"


def _repo_immutable_tags(rec: AssetRecord) -> Tuple[str, str]:
    fmt = str(G.prop(rec, "format") or "")
    if not fmt:
        return "WARN", "format not stated"
    if fmt != "DOCKER":
        return "PASS", f"not a Docker repository ({fmt.lower()})"
    if G.prop(rec, "dockerConfig", "immutableTags"):
        return "PASS", "immutable tags"
    return "FAIL", "tags are mutable"


# ── Memorystore, Dataproc, Spanner ──────────────────────────────────────────
def _redis_version(rec: AssetRecord) -> Tuple[str, str]:
    version = str(G.prop(rec, "redisVersion") or "")
    if not version:
        return "WARN", "redisVersion not stated"
    parts = version.upper().split("_")
    if len(parts) < 2 or parts[0] != "REDIS" or not parts[1].isdigit():
        return "WARN", f"redisVersion {version} not understood"
    if int(parts[1]) < 6:
        return "FAIL", f"{version} is past upstream end of life"
    return "PASS", version


def _dataproc_kerberos(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "config", "securityConfig", "kerberosConfig", "enableKerberos"):
        return "PASS", "Hadoop secure mode (Kerberos) on"
    return "FAIL", "Hadoop secure mode (Kerberos) off"


def _dataproc_service_account(rec: AssetRecord) -> Tuple[str, str]:
    sa = str(G.prop(rec, "config", "gceClusterConfig", "serviceAccount") or "")
    if not sa:
        return "FAIL", "no service account named (Compute Engine default used)"
    if G.is_default_service_account(sa):
        return "FAIL", f"default service account {sa}"
    return "PASS", sa


def _dataproc_shielded(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "config", "gceClusterConfig", "shieldedInstanceConfig")
    if not isinstance(cfg, dict):
        return "FAIL", "shieldedInstanceConfig not set (Secure Boot off)"
    off = [k for k in ("enableSecureBoot", "enableVtpm", "enableIntegrityMonitoring")
           if not cfg.get(k)]
    if off:
        return "FAIL", "off: " + ", ".join(off)
    return "PASS", "Secure Boot, vTPM and integrity monitoring on"


def _dataproc_image(rec: AssetRecord) -> Tuple[str, str]:
    version = str(G.prop(rec, "config", "softwareConfig", "imageVersion") or "")
    if not version:
        return "WARN", "softwareConfig.imageVersion not stated"
    major = version.split(".", 1)[0].split("-", 1)[0]
    if not major.isdigit():
        return "WARN", f"imageVersion {version} not understood"
    if int(major) < 2:
        return "FAIL", f"image {version} is a 1.x image, past end of support"
    return "PASS", f"image {version}"


def _spanner_drop_protection(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "enableDropProtection"):
        return "PASS", "drop protection on"
    return "FAIL", "drop protection off"


# ── Cloud Composer ──────────────────────────────────────────────────────────
def _composer_cfg(rec: AssetRecord) -> Optional[dict]:
    cfg = G.prop(rec, "config")
    return cfg if isinstance(cfg, dict) else None


def _composer_private(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _composer_cfg(rec)
    if cfg is None:
        return "WARN", "config not stated"
    if (cfg.get("privateEnvironmentConfig") or {}).get("enablePrivateEnvironment"):
        return "PASS", "private IP environment"
    return "FAIL", "public IP environment"


def _composer_web_acl(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _composer_cfg(rec)
    if cfg is None:
        return "WARN", "config not stated"
    ranges = [str(r.get("value") or "")
              for r in ((cfg.get("webServerNetworkAccessControl") or {}).get("allowedIpRanges") or [])]
    if not ranges:
        return "FAIL", "no allowed IP range set (every address admitted)"
    wide = [r for r in ranges if G.covers_internet(r)]
    if wide:
        return "FAIL", "allowed range covers the internet: " + ", ".join(wide)
    return "PASS", f"{len(ranges)} allowed range(s)"


def _composer_cmek(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _composer_cfg(rec)
    if cfg is None:
        return "WARN", "config not stated"
    if (cfg.get("encryptionConfig") or {}).get("kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


def _composer_service_account(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _composer_cfg(rec)
    if cfg is None:
        return "WARN", "config not stated"
    sa = str((cfg.get("nodeConfig") or {}).get("serviceAccount") or "")
    if not sa:
        return "FAIL", "no service account named (Compute Engine default used)"
    if G.is_default_service_account(sa):
        return "FAIL", f"default service account {sa}"
    return "PASS", sa


def _composer_version(rec: AssetRecord) -> Tuple[str, str]:
    cfg = _composer_cfg(rec)
    if cfg is None:
        return "WARN", "config not stated"
    image = str((cfg.get("softwareConfig") or {}).get("imageVersion") or "")
    if not image:
        return "WARN", "softwareConfig.imageVersion not stated"
    if not image.startswith("composer-"):
        return "WARN", f"imageVersion {image} not understood"
    major = image[len("composer-"):].split("-", 1)[0].split(".", 1)[0]
    if not major.isdigit():
        return "WARN", f"imageVersion {image} not understood"
    if int(major) < 2:
        return "FAIL", f"{image} is a Composer 1 image, past end of support"
    return "PASS", image


CHECKS: Dict[str, tuple] = {
    "GCP-SQL-01": ("sql_instances", _sql_public_ip),
    "GCP-SQL-02": ("sql_instances", _sql_open_network),
    "GCP-SQL-03": ("sql_instances", _sql_ssl),
    "GCP-SQL-04": ("sql_instances", _sql_backups),
    "GCP-SQL-05": ("sql_instances", _sql_pitr),
    "GCP-SQL-06": ("sql_instances", _sql_deletion_protection),
    "GCP-SQL-07": ("sql_instances", _sql_cmek),
    "GCP-SQL-08": ("sql_instances", _sql_password_policy),
    "GCP-SQL-09": ("sql_instances", _sql_ha),
    "GCP-BQ-01": ("bq_datasets", _bq_public),
    "GCP-BQ-02": ("bq_datasets", _bq_default_cmek),
    "GCP-BQ-03": ("bq_tables", _bq_table_cmek),
    "GCP-KMS-01": ("kms_keys", _kms_rotation),
    "GCP-KMS-02": ("kms_key_iam", _kms_public_iam),
    "GCP-SEC-01": ("secret_iam", _public_iam),
    "GCP-SEC-02": ("secrets", _secret_rotation),
    "GCP-SEC-03": ("secrets", _secret_cmek),
    "GCP-PUBSUB-01": ("pubsub_topic_iam", _public_iam),
    "GCP-PUBSUB-02": ("pubsub_topics", _topic_cmek),
    "GCP-AR-01": ("artifact_repo_iam", _public_iam),
    "GCP-REDIS-01": ("redis_instances", _redis_auth),
    "GCP-REDIS-02": ("redis_instances", _redis_tls),
    "GCP-DATAPROC-01": ("dataproc_clusters", _dataproc_cmek),
    "GCP-DATAPROC-02": ("dataproc_clusters", _dataproc_internal),
    "GCP-SPANNER-01": ("spanner_databases", _spanner_cmek),
    "GCP-BIGTABLE-01": ("bigtable_clusters", _bigtable_cmek),
    "GCP-FILESTORE-01": ("filestore_instances", _filestore_cmek),
    "GCP-SQL-36": ("sql_instances", _sql_iam_auth),
    "GCP-SQL-37": ("sql_instances", _sql_version_eol),
    "GCP-SQL-38": ("sql_instances", _sql_server_ca),
    "GCP-SQL-39": ("sql_instances", _labels("settings", "userLabels")),
    "GCP-BQ-04": ("bq_datasets", _bq_consumer_identities),
    "GCP-BQ-05": ("bq_datasets", _labels("labels")),
    "GCP-KMS-03": ("kms_key_iam", _kms_key_users),
    "GCP-SEC-04": ("secret_iam", _secret_wide_grant),
    "GCP-PUBSUB-03": ("pubsub_topics", _labels("labels")),
    "GCP-PUBSUB-04": ("pubsub_subscriptions", _sub_push_auth),
    "GCP-PUBSUB-05": ("pubsub_subscriptions", _sub_dead_letter),
    "GCP-AR-02": ("artifact_repos", _repo_cmek),
    "GCP-AR-03": ("artifact_repos", _repo_cleanup),
    "GCP-AR-04": ("artifact_repos", _repo_immutable_tags),
    "GCP-REDIS-03": ("redis_instances", _redis_version),
    "GCP-DATAPROC-03": ("dataproc_clusters", _dataproc_kerberos),
    "GCP-DATAPROC-04": ("dataproc_clusters", _dataproc_service_account),
    "GCP-DATAPROC-05": ("dataproc_clusters", _dataproc_shielded),
    "GCP-DATAPROC-06": ("dataproc_clusters", _labels("labels")),
    "GCP-DATAPROC-07": ("dataproc_clusters", _dataproc_image),
    "GCP-SPANNER-02": ("spanner_databases", _spanner_drop_protection),
    "GCP-COMPOSER-01": ("composer_environments", _composer_private),
    "GCP-COMPOSER-02": ("composer_environments", _composer_web_acl),
    "GCP-COMPOSER-03": ("composer_environments", _composer_cmek),
    "GCP-COMPOSER-04": ("composer_environments", _composer_service_account),
    "GCP-COMPOSER-05": ("composer_environments", _labels("labels")),
    "GCP-COMPOSER-06": ("composer_environments", _composer_version),
}
for _cid in _SQL_FLAGS:
    CHECKS[_cid] = ("sql_instances", _sql_flag(_cid))
PROJECT_CHECKS: Dict[str, tuple] = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
