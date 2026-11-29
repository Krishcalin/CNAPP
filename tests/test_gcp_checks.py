"""engine/gcp_checks — the GCP check families over the fake Cloud Asset Inventory.

The parametrised test puts each check in front of a configured, a misconfigured and an
unstated resource and requires PASS, FAIL and WARN (or INFO) respectively, so a check can
neither invent a PASS from silence nor fail a resource for what it never said.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import aws_checkdef as D                                     # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402

PUB = "allUsers"
SA = "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"


def _verdict(cid, row, *, collected_at=F.COLLECTED_AT):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      collected_at=collected_at)
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    rec = I.normalize(snap)[family][0]
    return C.CHECKS[cid][1](rec)[0]


CASES = [
    # id, configured row, misconfigured row, unstated row (None when the family has no unstated shape)
    ("GCP-IAM-01", F.project_iam(("roles/viewer", "group:a@acme.com")),
     F.project_iam(("roles/viewer", PUB)), F.asset(I.PROJECT_TYPE, "//cloudresourcemanager.googleapis.com/projects/1", iam={})),
    ("GCP-IAM-02", F.project_iam(("roles/viewer", SA)), F.project_iam(("roles/editor", SA)), None),
    ("GCP-IAM-03", F.project_iam(("roles/iam.serviceAccountUser", SA)),
     F.project_iam(("roles/iam.serviceAccountUser", "user:dev@acme.com")), None),
    ("GCP-IAM-04", F.project_iam(("roles/viewer", "user:dev@acme.com")),
     F.project_iam(("roles/viewer", "user:dev@gmail.com")), None),
    ("GCP-IAM-05", F.project_iam(("roles/iam.serviceAccountAdmin", "group:a@acme.com"), ("roles/iam.serviceAccountUser", "group:b@acme.com")),
     F.project_iam(("roles/iam.serviceAccountAdmin", "group:a@acme.com"), ("roles/iam.serviceAccountUser", "group:a@acme.com")), None),
    ("GCP-IAM-06", F.project_iam(("roles/cloudkms.admin", "group:a@acme.com"), ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "group:b@acme.com")),
     F.project_iam(("roles/cloudkms.admin", "group:a@acme.com"), ("roles/cloudkms.cryptoKeyEncrypterDecrypter", "group:a@acme.com")), None),
    ("GCP-IAM-07", F.sa_key("a@p.iam.gserviceaccount.com", "k", user_managed=False),
     F.sa_key("a@p.iam.gserviceaccount.com", "k"), F.asset("iam.googleapis.com/ServiceAccountKey", "//iam.googleapis.com/x/keys/k", {})),
    ("GCP-IAM-08", F.sa_key("a@p.iam.gserviceaccount.com", "k", valid_after="2025-12-01T00:00:00Z"),
     F.sa_key("a@p.iam.gserviceaccount.com", "k", valid_after="2024-01-01T00:00:00Z"),
     F.asset("iam.googleapis.com/ServiceAccountKey", "//iam.googleapis.com/x/keys/k", {"keyType": "USER_MANAGED"})),
    ("GCP-IAM-09", F.service_account_iam("a@p.iam.gserviceaccount.com", ("roles/iam.serviceAccountUser", "group:a@acme.com")),
     F.service_account_iam("a@p.iam.gserviceaccount.com", ("roles/iam.serviceAccountUser", PUB)), None),
    ("GCP-IAM-10", F.custom_role("ro", "storage.buckets.list"), F.custom_role("esc", "iam.serviceAccounts.actAs"),
     F.asset("iam.googleapis.com/Role", "//iam.googleapis.com/projects/p/roles/x", {"name": "x"})),
    ("GCP-IAM-11", F.api_key("k", deleted=True), F.api_key("k"), None),
    ("GCP-IAM-12", F.api_key("k", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}], "browserKeyRestrictions": {"allowedReferrers": ["https://acme.com/*"]}}),
     F.api_key("k"), None),
    ("GCP-IAM-13", F.api_key("k", create_time="2025-12-01T00:00:00Z"), F.api_key("k", create_time="2024-01-01T00:00:00Z"),
     F.asset("apikeys.googleapis.com/Key", "//apikeys.googleapis.com/x/keys/k", {"name": "k"})),
    ("GCP-STG-01", F.bucket_iam("b", ("roles/storage.objectViewer", "group:a@acme.com")), F.bucket_iam("b", ("roles/storage.objectViewer", PUB)),
     F.asset("storage.googleapis.com/Bucket", "//storage.googleapis.com/b", iam={})),
    ("GCP-STG-02", F.bucket("b"), F.bucket("b", ubla=False), F.bucket("b", ubla=None)),
    # GCP-STG-03 is not here: an ``inherited`` bucket is judged by its project's organization
    # policy (R-74), which a one-family snapshot cannot hold, so its PASS / FAIL / WARN are in
    # tests/test_gcp_review_lows.py with the policies that decide them.
    ("GCP-STG-04", F.bucket("b"), F.bucket("b", versioning=False), None),
    ("GCP-STG-05", F.bucket("b"), F.bucket("b", log_bucket=None), None),
    ("GCP-STG-06", F.bucket("b"), F.bucket("b", kms=None), None),
    ("GCP-STG-07", F.bucket("b"), F.bucket("b", retention_locked=False), None),
    ("GCP-VM-01", F.instance("v"), F.instance("v", sa=F.DEFAULT_SA), None),
    ("GCP-VM-02", F.instance("v"), F.instance("v", sa=F.DEFAULT_SA, scopes=("https://www.googleapis.com/auth/cloud-platform",)), None),
    ("GCP-VM-39", F.instance("v"), F.instance("v", scopes=("https://www.googleapis.com/auth/cloud-platform",)), None),
    ("GCP-VM-04", F.compute_project(), F.compute_project(oslogin="FALSE"), None),
    ("GCP-VM-06", F.instance("v"), F.instance("v", can_ip_forward=True), F.asset("compute.googleapis.com/Instance", "//compute.googleapis.com/x/instances/v", {"name": "v"})),
    ("GCP-VM-07", F.instance("v"), F.instance("v", shielded=False), None),
    ("GCP-VM-08", F.instance("v"), F.instance("v", public_ip=True), F.asset("compute.googleapis.com/Instance", "//compute.googleapis.com/x/instances/v", {"name": "v"})),
    ("GCP-VM-10", F.instance("v", confidential=True), F.instance("v"), None),
    ("GCP-NET-01", F.network("prod"), F.network("default"), None),
    ("GCP-NET-02", F.network("prod"), F.network("auto", auto=True), F.asset("compute.googleapis.com/Network", "//compute.googleapis.com/x/networks/n", {"name": "n"})),
    ("GCP-NET-03", F.firewall("f"), F.firewall("f", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp", "ports": ["20-30"]},)),
     F.asset("compute.googleapis.com/Firewall", "//compute.googleapis.com/x/firewalls/f", {"name": "f"})),
    ("GCP-NET-04", F.firewall("f"), F.firewall("f", sources=("::/0",), allowed=({"IPProtocol": "tcp", "ports": ["3389"]},)), None),
    ("GCP-NET-05", F.firewall("f"), F.firewall("f", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp"},)), None),
    ("GCP-NET-06", F.firewall("f", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp", "ports": ["443"]},)),
     F.firewall("f", sources=("0.0.0.0/0",), allowed=({"IPProtocol": "tcp", "ports": ["5432"]},)), None),
    ("GCP-NET-07", F.firewall("f"), F.firewall("f", logging=False), None),
    ("GCP-NET-08", F.subnetwork("s"), F.subnetwork("s", flow_logs=False), None),
    ("GCP-NET-09", F.subnetwork("s"), F.subnetwork("s", pga=False), F.subnetwork("s", pga=None)),
    ("GCP-NET-10", F.dns_zone("z"), F.dns_zone("z", dnssec="off"), None),
    ("GCP-NET-11", F.dns_zone("z"), F.dns_zone("z", algorithms=("rsasha1", "rsasha256")), None),
    ("GCP-SQL-01", F.sql_instance("s"), F.sql_instance("s", public_ip=True), F.asset("sqladmin.googleapis.com/Instance", "//cloudsql.googleapis.com/x/instances/s", {"name": "s"})),
    ("GCP-SQL-02", F.sql_instance("s", public_ip=True, authorized=("203.0.113.0/24",)), F.sql_instance("s", public_ip=True, authorized=("0.0.0.0/0",)), None),
    ("GCP-SQL-03", F.sql_instance("s"), F.sql_instance("s", ssl_mode="ALLOW_UNENCRYPTED_AND_ENCRYPTED"), None),
    ("GCP-SQL-04", F.sql_instance("s"), F.sql_instance("s", backups=False), None),
    ("GCP-SQL-05", F.sql_instance("s", version="MYSQL_8_0"), F.sql_instance("s", version="MYSQL_8_0", pitr=False), None),
    ("GCP-SQL-11", F.sql_instance("s", version="MYSQL_8_0", flags={"local_infile": "off"}),
     F.sql_instance("s", version="MYSQL_8_0", flags={"local_infile": "on"}), None),
    ("GCP-SQL-12", F.sql_instance("s", flags={"log_connections": "on"}), F.sql_instance("s"), None),
    ("GCP-SQL-16", F.sql_instance("s", flags={"log_min_duration_statement": "-1"}),
     F.sql_instance("s", flags={"log_min_duration_statement": "500"}), None),
    # CIS 6.3.3 asks for a NON-limiting value: unset or 0 passes, a limit fails (#75)
    ("GCP-SQL-20", F.sql_instance("s", version="SQLSERVER_2019_STANDARD"),
     F.sql_instance("s", version="SQLSERVER_2019_STANDARD", flags={"user connections": "100"}), None),
    ("GCP-SQL-21", F.sql_instance("s", version="SQLSERVER_2019_STANDARD"),
     F.sql_instance("s", version="SQLSERVER_2019_STANDARD", flags={"user options": "16"}), None),
    ("GCP-BQ-01", F.bq_dataset("d"), F.bq_dataset("d", access=({"role": "READER", "iamMember": "allUsers"},)),
     F.asset("bigquery.googleapis.com/Dataset", "//bigquery.googleapis.com/x/datasets/d", {})),
    ("GCP-BQ-02", F.bq_dataset("d"), F.bq_dataset("d", kms=None), None),
    ("GCP-KMS-01", F.kms_key("k"), F.kms_key("k", rotation="31536000s"), None),
    ("GCP-KMS-02", F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyEncrypterDecrypter", SA)),
     F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyDecrypter", "allAuthenticatedUsers")), None),
    ("GCP-GKE-01", F.gke_cluster("c"), F.gke_cluster("c", private_nodes=False), None),
    ("GCP-GKE-02", F.gke_cluster("c"), F.gke_cluster("c", authorized=("0.0.0.0/0",)), None),
    ("GCP-GKE-03", F.gke_cluster("c"), F.gke_cluster("c", abac=True), None),
    ("GCP-GKE-04", F.gke_cluster("c"), F.gke_cluster("c", client_cert=True), None),
    ("GCP-GKE-05", F.gke_cluster("c"), F.gke_cluster("c", workload_pool=None), None),
    ("GCP-GKE-06", F.gke_cluster("c"), F.gke_cluster("c", node_sa="default"), None),
    ("GCP-GKE-08", F.gke_cluster("c"), F.gke_cluster("c", dataplane_v2=False), None),
    ("GCP-GKE-15", F.gke_cluster("c"), F.gke_cluster("c", metadata_mode="GCE_METADATA"), None),
    ("GCP-LOG-03", F.log_bucket(), F.log_bucket(locked=False), None),
    ("GCP-RUN-01", F.run_service_iam("s", ("roles/run.invoker", SA)), F.run_service_iam("s", ("roles/run.invoker", PUB)), None),
    ("GCP-RUN-02", F.run_service("s"), F.run_service("s", ingress="all"), None),
    ("GCP-RUN-03", F.run_service("s"), F.run_service("s", sa=F.DEFAULT_SA), None),
    ("GCP-FN-01", F.function_iam("f", ("roles/cloudfunctions.invoker", SA)), F.function_iam("f", ("roles/cloudfunctions.invoker", PUB)), None),
    ("GCP-FN-02", F.function("f"), F.function("f", ingress="ALLOW_ALL"), None),
    ("GCP-FN-04", F.function("f"), F.function("f", security_level="SECURE_OPTIONAL"), None),
    ("GCP-AI-01", F.notebook("n"), F.notebook("n", no_public_ip=False), None),
    ("GCP-AI-05", F.notebook("n"), F.notebook("n", sa=F.DEFAULT_SA), None),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, good, bad, unstated):
    assert _verdict(cid, good) == "PASS", cid
    assert _verdict(cid, bad) == "FAIL", cid
    if unstated is not None:
        assert _verdict(cid, unstated) in ("WARN", "FAIL"), f"{cid}: silence must not pass"


def test_an_age_check_without_a_collection_time_does_not_guess():
    row = F.sa_key("a@p.iam.gserviceaccount.com", "k", valid_after="2024-01-01T00:00:00Z")
    assert _verdict("GCP-IAM-08", row, collected_at=0.0) == "WARN"
    assert _verdict("GCP-IAM-08", row) == "FAIL"


def test_a_gap_is_not_evaluated_and_names_its_cause():
    snap = I.collect(F.FakeAssets(F.exposed_estate(), deny={"buckets"}), F.SCOPE)
    scan = C.evaluate(snap)
    rows = {(r.check_id, r.status) for r in scan.results if r.check_id == "GCP-STG-02"}
    assert rows == {("GCP-STG-02", "INFO")}
    assert "cloudasset.assets.listResource" in scan._coverage.not_evaluated["GCP-STG-02"]
    assert not scan._coverage.complete
    assert ("GCP-STG-01", "FAIL") in {(r.check_id, r.status) for r in scan.results}, \
        "the bucket IAM family is a different listing and still runs"


def test_an_empty_family_is_info_never_pass():
    snap = I.collect(F.FakeAssets({"projects": [F.project()]}), F.SCOPE)
    scan = C.evaluate(snap)
    assert all(r.status == "INFO" for r in scan.results if r.check_id in C.CHECKS)
    assert any("No Cloud Storage buckets in scope" in r.message for r in scan.results)
    assert scan._coverage.complete


def test_project_checks_judge_each_visible_project():
    estate = F.hardened_estate()
    estate["projects"].append(F.project("111111111111", "acme-dev"))
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE)
    scan = C.evaluate(snap)
    rows = {(r.resource, r.status) for r in scan.results if r.check_id == "GCP-IAM-14"}
    assert ("//cloudresourcemanager.googleapis.com/projects/987654321098", "PASS") in rows
    assert ("//cloudresourcemanager.googleapis.com/projects/111111111111", "FAIL") in rows


def test_a_metric_without_an_alert_fails_and_with_a_disabled_alert_fails():
    estate = F.hardened_estate()
    estate["alert_policies"] = [a for a in estate["alert_policies"] if "owner" not in a["resource"]["data"]["displayName"]]
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-LOG-04"} == {"FAIL"}
    estate["alert_policies"].append(F.alert_policy("alert-owner", "owner", enabled=False))
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-LOG-04"} == {"FAIL"}


def test_an_org_policy_set_nowhere_is_not_established_and_never_passes():
    estate = F.hardened_estate()
    estate["org_policies"] = []
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    rows = {r.status for r in C.evaluate(snap).results if r.check_id.startswith("GCP-ORG-")}
    assert rows == {"WARN"}


def test_an_org_policy_enforced_at_the_organization_reaches_the_project():
    estate = F.hardened_estate()
    estate["org_policies"] = [F.org_policy_asset("compute.requireOsLogin", enforced=True, node="org")]
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-ORG-08"} == {"PASS"}
    estate["org_policies"].append(F.org_policy_asset("compute.requireOsLogin", enforced=False))
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-ORG-08"} == {"FAIL"}, \
        "the project's own explicit policy wins over the organization's"


def test_an_export_sink_inherited_from_the_organization_counts():
    estate = F.hardened_estate()
    estate["log_sinks"] = [F.log_sink("org-all", include_children=True, project_scoped=False)]
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-LOG-02"} == {"PASS"}
    estate["log_sinks"] = [F.log_sink("org-partial", include_children=False, project_scoped=False)]
    snap = I.collect(F.FakeAssets(estate), F.SCOPE)
    assert {r.status for r in C.evaluate(snap).results if r.check_id == "GCP-LOG-02"} == {"FAIL"}


def test_the_declarations_are_gcp_checks_with_cai_permissions_only():
    """Every check reads through Cloud Asset Inventory, so the onboarding grant is
    roles/cloudasset.viewer, with ONE declared exception: the reads of engine/gcp_reads
    (the effective organization policy, Access Approval settings, the opt-in Workspace
    directory), each a permission the declaration itself names. Nothing else may appear."""
    from engine import gcp_reads
    declared_reads = {r.permission for r in gcp_reads.READS.values()}
    for cid, d in C.DEFS.items():
        assert d.provider == "gcp" and cid.startswith("GCP-"), cid
        assert "gcloud " in d.remediation, cid
        assert d.permissions, cid
        assert any(p.action.startswith("cloudasset.assets.list") for p in d.permissions), \
            f"{cid}: every check reads at least one CAI listing"
        assert all(p.action.startswith("cloudasset.assets.list") or p.action in declared_reads
                   for p in d.permissions), f"{cid}: a permission outside CAI and the declared reads"
        assert set(d.compliance) >= set(D.FRAMEWORKS), cid


def test_every_nist_id_is_inside_the_frozen_universe():
    import json
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "compliance", "crosswalk.json"), encoding="utf-8") as fh:
        universe = set(json.load(fh)["nist_universe"])
    bad = sorted((cid, d.compliance["NIST"]) for cid, d in C.DEFS.items()
                 if d.compliance["NIST"] not in universe)
    assert bad == [], bad


def test_the_finding_catalog_is_deduped_and_ranked():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    cat = C.evaluate(snap)._build_finding_catalog()
    ids = [e["check_id"] for e in cat]
    assert len(ids) == len(set(ids))
    sev = [e["severity"] for e in cat]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    assert sev == sorted(sev, key=lambda s: order[s])
    e = next(x for x in cat if x["check_id"] == "GCP-NET-05")
    assert e["count"] >= 1 and e["affected"] and e["steps"] and e["risk"]
