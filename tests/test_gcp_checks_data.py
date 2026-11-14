"""engine/gcp_checks_data, second tranche — the Cloud SQL flags beyond the CIS v5 core, the
date checks (engine end of support, server CA expiry), labels, consumer identities, KMS key
users, Pub/Sub subscriptions, Artifact Registry, Memorystore version, Dataproc hardening,
Spanner drop protection and Cloud Composer.

Each check faces a configured, a misconfigured and (where the family has one) an unstated
resource and must answer PASS, FAIL and WARN-or-FAIL: silence is never a PASS, and an
engine-specific flag is never judged on another engine.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_data as X                                           # noqa: E402
from engine import gcp_checks as C, gcp_checks_data as M, gcp_inventory as I   # noqa: E402

SA = "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"
SQL_TYPE = "sqladmin.googleapis.com/Instance"
SQL_ID = "//cloudsql.googleapis.com/projects/acme-prod/instances/s"
NEW_IDS = [
    *[f"GCP-SQL-{n}" for n in range(25, 40)], "GCP-BQ-04", "GCP-BQ-05", "GCP-KMS-03", "GCP-SEC-04",
    "GCP-PUBSUB-03", "GCP-PUBSUB-04", "GCP-PUBSUB-05", "GCP-AR-02", "GCP-AR-03", "GCP-AR-04",
    "GCP-REDIS-03", "GCP-DATAPROC-03", "GCP-DATAPROC-04", "GCP-DATAPROC-05", "GCP-DATAPROC-06",
    "GCP-DATAPROC-07", "GCP-SPANNER-02", *[f"GCP-COMPOSER-0{n}" for n in range(1, 7)],
]


def _verdict(cid, row, *, collected_at=F.COLLECTED_AT):
    family = M.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      collected_at=collected_at)
    M.bind(snap)
    rec = I.normalize(snap)[family][0]
    return M.CHECKS[cid][1](rec)


def _status(cid, row, **kw):
    return _verdict(cid, row, **kw)[0]


def pg(flags=None, **kw):
    return F.sql_instance("s", flags=flags, **kw)


def pg_noflags():
    return F.asset(SQL_TYPE, SQL_ID, {"name": "s", "databaseVersion": "POSTGRES_15", "settings": {}})


CASES = [
    # id, configured, misconfigured, unstated (None when the family has no unstated shape)
    ("GCP-SQL-25", pg({"log_error_verbosity": "default"}), pg({"log_error_verbosity": "verbose"}), None),
    ("GCP-SQL-26", pg({"log_statement": "ddl"}), pg({"log_statement": "none"}), pg_noflags()),
    ("GCP-SQL-27", pg({"log_hostname": "off"}), pg({"log_hostname": "on"}), None),
    ("GCP-SQL-28", pg({"log_parser_stats": "off"}), pg({"log_parser_stats": "on"}), None),
    ("GCP-SQL-29", pg({"log_planner_stats": "off"}), pg({"log_planner_stats": "on"}), None),
    ("GCP-SQL-30", pg({"log_executor_stats": "off"}), pg({"log_executor_stats": "on"}), None),
    ("GCP-SQL-31", pg({"log_statement_stats": "off"}), pg({"log_statement_stats": "on"}), None),
    ("GCP-SQL-32", pg({"log_temp_files": "0"}), pg({"log_temp_files": "-1"}), pg_noflags()),
    ("GCP-SQL-33", pg({"log_lock_waits": "on"}), pg({"log_lock_waits": "off"}), pg_noflags()),
    ("GCP-SQL-34", pg({"log_checkpoints": "on"}), pg({"log_checkpoints": "off"}), pg_noflags()),
    ("GCP-SQL-35", pg({"log_duration": "on"}), pg({"log_duration": "off"}), pg_noflags()),
    ("GCP-SQL-36", pg({"cloudsql.iam_authentication": "on"}), pg({"cloudsql.iam_authentication": "off"}), pg_noflags()),
    ("GCP-SQL-37", pg(version="POSTGRES_17"), pg(version="POSTGRES_12"),
     F.asset(SQL_TYPE, SQL_ID, {"name": "s", "settings": {}})),
    ("GCP-SQL-38", X.sql_instance("s", ca_expires="2099-01-01T00:00:00Z"),
     X.sql_instance("s", ca_expires="2025-06-01T00:00:00Z"), F.sql_instance("s")),
    ("GCP-SQL-39", X.sql_instance("s", labels=X.LABELS), F.sql_instance("s"), None),
    ("GCP-BQ-04", F.bq_dataset("d"), F.bq_dataset("d", access=({"role": "READER", "userByEmail": "x@gmail.com"},)),
     F.asset("bigquery.googleapis.com/Dataset", "//bigquery.googleapis.com/x/datasets/d", {})),
    ("GCP-BQ-05", X.bq_dataset("d", labels=X.LABELS), F.bq_dataset("d"), None),
    ("GCP-KMS-03", X.kms_key_iam_users("k", 3), X.kms_key_iam_users("k", 4),
     F.asset("cloudkms.googleapis.com/CryptoKey", "//cloudkms.googleapis.com/x/cryptoKeys/k", iam={})),
    ("GCP-SEC-04", F.secret_iam("s", ("roles/secretmanager.secretAccessor", SA)),
     F.secret_iam("s", ("roles/secretmanager.secretAccessor", "domain:acme.com")),
     F.asset("secretmanager.googleapis.com/Secret", "//secretmanager.googleapis.com/x/secrets/s", iam={})),
    ("GCP-PUBSUB-03", X.topic("t", labels=X.LABELS), F.topic("t"), None),
    ("GCP-PUBSUB-04", X.subscription("s", push_endpoint=X.PUSH_ENDPOINT, oidc_sa="p@acme-prod.iam.gserviceaccount.com"),
     X.subscription("s", push_endpoint=X.PUSH_ENDPOINT), None),
    ("GCP-PUBSUB-05", X.subscription("s", dead_letter="dlq"), X.subscription("s"), None),
    ("GCP-AR-02", X.artifact_repo("r"), X.artifact_repo("r", kms=None), None),
    ("GCP-AR-03", X.artifact_repo("r"), X.artifact_repo("r", cleanup=None), None),
    ("GCP-AR-04", X.artifact_repo("r"), X.artifact_repo("r", immutable=False),
     F.asset("artifactregistry.googleapis.com/Repository", "//artifactregistry.googleapis.com/x/repositories/r", {"name": "r"})),
    ("GCP-REDIS-03", X.redis("c"), X.redis("c", version="REDIS_5_0"), F.redis("c")),
    ("GCP-DATAPROC-03", X.dataproc("c"), X.dataproc("c", kerberos=False), None),
    ("GCP-DATAPROC-04", X.dataproc("c"), X.dataproc("c", sa=None), None),
    ("GCP-DATAPROC-05", X.dataproc("c"), X.dataproc("c", shielded=False), None),
    ("GCP-DATAPROC-06", X.dataproc("c", labels=X.LABELS), X.dataproc("c"), None),
    ("GCP-DATAPROC-07", X.dataproc("c"), X.dataproc("c", image="1.5.75-debian10"), X.dataproc("c", image=None)),
    ("GCP-SPANNER-02", X.spanner_db("d"), X.spanner_db("d", drop_protection=False), None),
    ("GCP-COMPOSER-01", X.composer("e"), X.composer("e", private=False), X.composer("e", config=False)),
    ("GCP-COMPOSER-02", X.composer("e"), X.composer("e", allowed_ips=("0.0.0.0/0",)), X.composer("e", config=False)),
    ("GCP-COMPOSER-03", X.composer("e"), X.composer("e", kms=None), X.composer("e", config=False)),
    ("GCP-COMPOSER-04", X.composer("e"), X.composer("e", sa=F.DEFAULT_SA), X.composer("e", config=False)),
    ("GCP-COMPOSER-05", X.composer("e", labels=X.LABELS), X.composer("e"), None),
    ("GCP-COMPOSER-06", X.composer("e"), X.composer("e", image="composer-1.20.12-airflow-1.10.15"),
     X.composer("e", image=None)),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, good, bad, unstated):
    assert _status(cid, good) == "PASS", cid
    assert _status(cid, bad) == "FAIL", cid
    if unstated is not None:
        assert _status(cid, unstated) in ("WARN", "FAIL"), f"{cid}: silence must not pass"


def test_every_new_check_is_declared_registered_and_the_old_ids_are_untouched():
    assert set(NEW_IDS) <= set(M.DEFS) and set(NEW_IDS) <= set(M.CHECKS)
    assert len(NEW_IDS) == 38
    # the first tranche keeps its numbers and its engines
    assert M._SQL_FLAGS["GCP-SQL-10"] == ("MYSQL", "skip_show_database", "on")
    assert M._SQL_FLAGS["GCP-SQL-24"] == ("SQLSERVER", "contained database authentication", "off")
    assert [c for c in M.CHECKS if c.startswith("GCP-SQL-")][:9] == [f"GCP-SQL-0{i}" for i in range(1, 10)]


@pytest.mark.parametrize("cid", [f"GCP-SQL-{n}" for n in range(25, 36)])
def test_a_postgresql_flag_is_not_judged_on_mysql_or_sql_server(cid):
    assert _verdict(cid, F.sql_instance("s", version="MYSQL_8_0")) == ("PASS", "not a Postgres instance")
    assert _status(cid, F.sql_instance("s", version="SQLSERVER_2019_STANDARD")) == "PASS"


def test_log_statement_accepts_ddl_mod_and_all_and_refuses_none_and_silence():
    for v in ("ddl", "mod", "all", "DDL"):
        assert _status("GCP-SQL-26", pg({"log_statement": v})) == "PASS", v
    assert _status("GCP-SQL-26", pg({"log_statement": "none"})) == "FAIL"
    assert _verdict("GCP-SQL-26", pg({})) == ("FAIL", "log_statement not set (engine default)")


def test_log_error_verbosity_accepts_default_and_terse_only():
    assert _status("GCP-SQL-25", pg({"log_error_verbosity": "terse"})) == "PASS"
    assert _status("GCP-SQL-25", pg({"log_error_verbosity": "TERSE"})) == "PASS"
    assert _status("GCP-SQL-25", pg({"log_error_verbosity": "verbose"})) == "FAIL"


def test_iam_database_authentication_uses_the_engine_s_own_flag_name():
    assert _verdict("GCP-SQL-36", F.sql_instance("s", version="MYSQL_8_0",
                                                 flags={"cloudsql_iam_authentication": "on"})) == \
        ("PASS", "cloudsql_iam_authentication=on")
    st, msg = _verdict("GCP-SQL-36", F.sql_instance("s", version="MYSQL_8_0",
                                                    flags={"cloudsql.iam_authentication": "on"}))
    assert st == "FAIL" and "cloudsql_iam_authentication not set" in msg, \
        "the PostgreSQL spelling does not satisfy MySQL"
    assert _verdict("GCP-SQL-36", pg({}))[1] == "cloudsql.iam_authentication not set (password authentication only)"
    st, msg = _verdict("GCP-SQL-36", F.sql_instance("s", version="SQLSERVER_2019_STANDARD"))
    assert st == "PASS" and "not judged" in msg
    assert _status("GCP-SQL-36", F.asset(SQL_TYPE, SQL_ID, {"name": "s", "settings": {"databaseFlags": []}})) == "WARN"


def test_the_version_table_is_judged_against_the_collection_time_not_today():
    row = pg(version="POSTGRES_12")
    assert _verdict("GCP-SQL-37", row) == ("FAIL", "POSTGRES_12 upstream support ended 2024-11-14")
    assert _status("GCP-SQL-37", row, collected_at=0.0) == "WARN"
    # the same instance, collected before the date, was supported then
    before = F.COLLECTED_AT - 3 * 365 * 86400
    assert _status("GCP-SQL-37", row, collected_at=before) == "PASS"
    # longest prefix wins: a minor-pinned version is judged as its major
    assert _status("GCP-SQL-37", pg(version="MYSQL_8_0_31")) == "PASS"
    assert _status("GCP-SQL-37", pg(version="MYSQL_5_7_44")) == "FAIL"
    assert _status("GCP-SQL-37", pg(version="SQLSERVER_2019_STANDARD")) == "PASS"
    st, msg = _verdict("GCP-SQL-37", pg(version="MARIADB_11"))
    assert st == "WARN" and "not in the upstream support table" in msg


def test_every_version_in_the_table_has_a_well_formed_date():
    from datetime import date
    for key, eol in M._SQL_UPSTREAM_EOL.items():
        date.fromisoformat(eol)
        assert key.split("_")[0] in ("MYSQL", "POSTGRES", "SQLSERVER"), key


def test_the_server_ca_check_warns_near_expiry_and_never_guesses_without_a_clock():
    soon = X.sql_instance("s", ca_expires="2026-01-20T00:00:00Z")      # 19 days after collection
    assert _verdict("GCP-SQL-38", soon) == ("FAIL", "server CA certificate expires in 19 days")
    later = X.sql_instance("s", ca_expires="2026-03-01T00:00:00Z")     # 59 days
    assert _status("GCP-SQL-38", later) == "PASS"
    assert _status("GCP-SQL-38", later, collected_at=0.0) == "WARN"
    assert _verdict("GCP-SQL-38", X.sql_instance("s", ca_expires="not-a-date"))[0] == "WARN"
    assert _verdict("GCP-SQL-38", F.sql_instance("s")) == ("WARN", "serverCaCert.expirationTime not stated")


def test_google_s_own_labels_do_not_count_as_an_owner():
    only_google = X.dataproc("c")                       # goog-dataproc-cluster-name only
    assert _verdict("GCP-DATAPROC-06", only_google) == ("FAIL", "no user-set labels (only Google's goog-* labels)")
    st, msg = _verdict("GCP-DATAPROC-06", X.dataproc("c", labels={"owner": "etl"}))
    assert (st, msg) == ("PASS", "labels: owner")
    assert _verdict("GCP-SQL-39", F.sql_instance("s")) == ("FAIL", "no labels")
    assert _verdict("GCP-SQL-39", X.sql_instance("s", labels={"owner": "dba"})) == ("PASS", "labels: owner")


def test_consumer_identities_on_a_dataset_in_every_access_shape():
    for entry in ({"role": "READER", "userByEmail": "x@gmail.com"},
                  {"role": "READER", "groupByEmail": "team@googlegroups.com"},
                  {"role": "READER", "iamMember": "user:x@outlook.com"},
                  {"role": "READER", "domain": "gmail.com"}):
        assert _status("GCP-BQ-04", F.bq_dataset("d", access=(entry,))) == "FAIL", entry
    for entry in ({"role": "READER", "userByEmail": "x@acme.com"},
                  {"role": "READER", "groupByEmail": "team@acme.com"},
                  {"role": "READER", "iamMember": SA},
                  {"role": "READER", "domain": "acme.com"},
                  {"role": "READER", "specialGroup": "projectReaders"}):
        assert _status("GCP-BQ-04", F.bq_dataset("d", access=(entry,))) == "PASS", entry


def test_kms_key_users_counts_use_roles_only_and_a_domain_is_unbounded():
    admins = F.kms_key_iam("k", ("roles/cloudkms.admin", *[f"user:a{i}@acme.com" for i in range(6)]))
    assert _verdict("GCP-KMS-03", admins) == ("PASS", "0 principal(s) can use the key"), \
        "cloudkms.admin manages the key and cannot use it"
    split = F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyEncrypter", "user:a@acme.com", "user:b@acme.com"),
                          ("roles/cloudkms.cryptoKeyDecrypter", "user:c@acme.com", "user:d@acme.com"))
    assert _status("GCP-KMS-03", split) == "FAIL", "users are counted across bindings"
    same = F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyEncrypter", "user:a@acme.com", "user:b@acme.com"),
                         ("roles/cloudkms.cryptoKeyDecrypter", "user:a@acme.com", "user:b@acme.com"))
    assert _status("GCP-KMS-03", same) == "PASS", "the same principal in two bindings is one user"
    st, msg = _verdict("GCP-KMS-03", F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "domain:acme.com")))
    assert st == "FAIL" and "unbounded" in msg


def test_secret_grants_to_a_domain_or_a_consumer_account_fail_and_a_group_in_the_org_passes():
    assert _status("GCP-SEC-04", F.secret_iam("s", ("roles/secretmanager.viewer", "group:ops@acme.com"))) == "PASS"
    assert _status("GCP-SEC-04", F.secret_iam("s", ("roles/secretmanager.secretAccessor", "user:x@gmail.com"))) == "FAIL"
    assert _status("GCP-SEC-04", F.secret_iam("s", ("roles/secretmanager.secretAccessor", "group:x@googlegroups.com"))) == "FAIL"


def test_a_pull_or_export_subscription_has_no_push_endpoint_to_authenticate():
    assert _verdict("GCP-PUBSUB-04", X.subscription("s")) == ("PASS", "no push endpoint (pull or export subscription)")
    row = X.subscription("s")
    row["resource"]["data"].pop("pushConfig")
    assert _status("GCP-PUBSUB-04", row) == "PASS"


def test_cleanup_policies_must_delete_and_must_not_be_dry_run_and_only_standard_repos_are_judged():
    st, msg = _verdict("GCP-AR-03", X.artifact_repo("r", cleanup="KEEP"))
    assert st == "FAIL" and "deletes anything" in msg
    st, msg = _verdict("GCP-AR-03", X.artifact_repo("r", dry_run=True))
    assert st == "FAIL" and "dry-run" in msg
    st, msg = _verdict("GCP-AR-03", X.artifact_repo("r", cleanup=None, mode="REMOTE_REPOSITORY"))
    assert st == "PASS" and "not judged" in msg
    st, msg = _verdict("GCP-AR-04", X.artifact_repo("r", fmt="MAVEN"))
    assert st == "PASS" and "not a Docker repository" in msg
    bare = X.artifact_repo("r")
    bare["resource"]["data"].pop("dockerConfig")
    assert _status("GCP-AR-04", bare) == "FAIL", "the API omits a false immutableTags"


def test_redis_versions_below_six_fail_and_an_odd_string_is_not_understood():
    for v in ("REDIS_3_2", "REDIS_4_0", "REDIS_5_0"):
        assert _status("GCP-REDIS-03", X.redis("c", version=v)) == "FAIL", v
    for v in ("REDIS_6_X", "REDIS_7_0", "REDIS_7_2"):
        assert _status("GCP-REDIS-03", X.redis("c", version=v)) == "PASS", v
    assert _status("GCP-REDIS-03", X.redis("c", version="VALKEY_8")) == "WARN"


def test_dataproc_images_and_identities():
    assert _status("GCP-DATAPROC-07", X.dataproc("c", image="2.0.68-debian10")) == "PASS"
    assert _status("GCP-DATAPROC-07", X.dataproc("c", image="1.4-ubuntu18")) == "FAIL"
    assert _status("GCP-DATAPROC-07", X.dataproc("c", image="preview-debian12")) == "WARN"
    assert _verdict("GCP-DATAPROC-04", X.dataproc("c", sa=None)) == \
        ("FAIL", "no service account named (Compute Engine default used)")
    assert _status("GCP-DATAPROC-04", X.dataproc("c", sa=F.DEFAULT_SA)) == "FAIL"
    row = X.dataproc("c")
    row["resource"]["data"]["config"]["gceClusterConfig"]["shieldedInstanceConfig"]["enableVtpm"] = False
    assert _verdict("GCP-DATAPROC-05", row) == ("FAIL", "off: enableVtpm")
    bare = F.dataproc("c")
    assert _status("GCP-DATAPROC-05", bare) == "FAIL" and _status("GCP-DATAPROC-03", bare) == "FAIL"


def test_composer_web_server_with_no_access_control_admits_everyone():
    st, msg = _verdict("GCP-COMPOSER-02", X.composer("e", allowed_ips=None))
    assert st == "FAIL" and "every address" in msg
    assert _status("GCP-COMPOSER-02", X.composer("e", allowed_ips=())) == "FAIL"
    assert _status("GCP-COMPOSER-02", X.composer("e", allowed_ips=("::/0",))) == "FAIL"
    assert _status("GCP-COMPOSER-02", X.composer("e", allowed_ips=("203.0.113.0/24", "198.51.100.7/32"))) == "PASS"
    assert _status("GCP-COMPOSER-06", X.composer("e", image="composer-2.9.7-airflow-2.9.3")) == "PASS"
    assert _status("GCP-COMPOSER-06", X.composer("e", image="airflow-2")) == "WARN"
    assert _verdict("GCP-COMPOSER-04", X.composer("e", sa=None)) == \
        ("FAIL", "no service account named (Compute Engine default used)")


def test_the_exposed_estate_passes_and_fails_every_new_check_under_the_frozen_clock():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    statuses = {}
    for r in C.evaluate(snap).results:
        statuses.setdefault(r.check_id, set()).add(r.status)
    missing = sorted(c for c in NEW_IDS if not {"PASS", "FAIL"} <= statuses.get(c, set()))
    assert missing == [], missing


def test_the_hardened_rows_pass_every_check_of_this_module_that_judges_them():
    """A hardened fixture row that fails a check of this module is either a wrong fixture or
    a wrong check; either way it is not hardened."""
    snap = I.collect(F.FakeAssets({"projects": [F.project()], **X.HARDENED}), F.SCOPE,
                     clock=lambda: F.COLLECTED_AT)
    bad = sorted((r.check_id, r.resource, r.message) for r in C.evaluate(snap).results
                 if r.check_id in M.CHECKS and r.status == "FAIL")
    assert bad == [], bad


def test_the_declarations_carry_runnable_gcloud_and_the_bq_install_note():
    for cid in NEW_IDS:
        d = M.DEFS[cid]
        assert "gcloud " in d.remediation and len(d.risk) >= 200 and len(d.steps) >= 2, cid
        if d.remediation.startswith("bq "):
            assert "gcloud components install bq" in d.remediation, cid
