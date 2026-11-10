"""The adversarial review of the GCP catalogue (Phase 2, slice 1) and its regressions:
one test per confirmed defect, each stating the input a real estate would present and
the verdict it must now receive.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_netcompute as X                                      # noqa: E402
from engine import gcp_checks as C, gcp_common as G, gcp_inventory as I  # noqa: E402

SA = "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"


def _record(cid, row):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      collected_at=F.COLLECTED_AT)
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    return C.CHECKS[cid][1](I.normalize(snap)[family][0])


def _project_rows(cid, rows_by_family, *, projects=(F.PROJECT,), ancestors=None, project_ids=None):
    snap = I.Snapshot(scope_uid=F.ORG_SCOPE, rows={k: list(v) for k, v in rows_by_family.items()},
                      projects=list(projects), collected_at=F.COLLECTED_AT,
                      ancestors=ancestors or {p: [f"organizations/{F.ORG}"] for p in projects},
                      project_ids=project_ids or {p: F.PROJECT_ID for p in projects})
    scan = C.evaluate(snap)
    return [(r.resource, r.status, r.message) for r in scan.results if r.check_id == cid]


# ── the split pair that dodges a /0 check ─────────────────────────────────────
def test_two_halves_of_the_address_space_cover_the_internet():
    assert G.internet_covering(["0.0.0.0/1", "128.0.0.0/1"]) == ["0.0.0.0/1", "128.0.0.0/1"]
    assert G.internet_covering(["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"])
    assert G.internet_covering(["::/1", "8000::/1"])
    assert G.internet_covering(["10.0.0.0/8", "0.0.0.0/1"]) == []
    assert G.internet_covering(["0.0.0.0/0", "10.0.0.0/8"]) == ["0.0.0.0/0"]


def test_an_ssh_rule_split_in_two_halves_still_fails():
    row = F.firewall("f", sources=("0.0.0.0/1", "128.0.0.0/1"),
                     allowed=({"IPProtocol": "tcp", "ports": ["22"]},))
    assert _record("GCP-NET-03", row)[0] == "FAIL"
    assert _record("GCP-NET-05", F.firewall("f", sources=("0.0.0.0/1", "128.0.0.0/1"),
                                             allowed=({"IPProtocol": "all"},)))[0] == "FAIL"


def test_cloud_sql_authorized_networks_in_two_halves_still_fail():
    row = F.sql_instance("s", public_ip=True, authorized=("0.0.0.0/1", "128.0.0.0/1"))
    assert _record("GCP-SQL-02", row)[0] == "FAIL"


def test_gke_authorized_networks_in_two_halves_still_fail_and_google_cidrs_are_named():
    assert _record("GCP-GKE-02", F.gke_cluster("c", authorized=("0.0.0.0/1", "128.0.0.0/1")))[0] == "FAIL"
    row = F.gke_cluster("c")
    row["resource"]["data"]["masterAuthorizedNetworksConfig"]["gcpPublicCidrsAccessEnabled"] = True
    status, message = _record("GCP-GKE-02", row)
    assert status == "FAIL" and "Google Cloud public address" in message


# ── audit configuration inherited from the organization ───────────────────────
def test_a_project_inheriting_the_organizations_audit_config_passes():
    org = F.asset("cloudresourcemanager.googleapis.com/Organization",
                  f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}",
                  iam=F.iam_policy(("roles/owner", "group:admins@acme.com"), audit=F.full_audit()),
                  project="")
    project = F.project_iam(("roles/viewer", SA))              # no auditConfigs of its own
    rows = _project_rows("GCP-LOG-01", {"resource_manager_iam": [org, project]})
    assert rows and rows[0][1] == "PASS" and "organizations/" in rows[0][2]


def test_a_project_with_nothing_full_anywhere_on_its_chain_fails_with_the_shortfall():
    org = F.asset("cloudresourcemanager.googleapis.com/Organization",
                  f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}",
                  iam=F.iam_policy(("roles/owner", "group:admins@acme.com"),
                                   audit=[{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}]),
                  project="")
    project = F.project_iam(("roles/viewer", SA))
    rows = _project_rows("GCP-LOG-01", {"resource_manager_iam": [org, project]})
    assert rows[0][1] == "FAIL" and "DATA_READ" in rows[0][2]


# ── hierarchy records belong to the project's OWN ancestors ───────────────────
def test_a_contact_on_a_sibling_folder_does_not_cover_the_project():
    own_folder, sibling = "folders/555", "folders/777"
    contact = {**F.essential_contact("security@acme.com", "SECURITY"),
               "name": f"//essentialcontacts.googleapis.com/{sibling}/contacts/1",
               "ancestors": [sibling, f"organizations/{F.ORG}"]}
    ancestors = {F.PROJECT: [own_folder, f"organizations/{F.ORG}"]}
    rows = _project_rows("GCP-IAM-14", {"essential_contacts": [contact]}, ancestors=ancestors)
    assert rows[0][1] == "FAIL"
    contact["ancestors"] = [own_folder, f"organizations/{F.ORG}"]
    contact["name"] = f"//essentialcontacts.googleapis.com/{own_folder}/contacts/1"
    rows = _project_rows("GCP-IAM-14", {"essential_contacts": [contact]}, ancestors=ancestors)
    assert rows[0][1] == "PASS"


# ── Cloud SQL: absent flags are none set; engine defaults; SQL Server scope ───
def test_an_instance_with_no_database_flags_key_is_judged_not_shrugged_at():
    row = F.sql_instance("m", version="MYSQL_8_0")
    del row["resource"]["data"]["settings"]["databaseFlags"]
    assert _record("GCP-SQL-11", row)[0] == "FAIL"           # local_infile default is on
    row = F.sql_instance("p")
    del row["resource"]["data"]["settings"]["databaseFlags"]
    status, message = _record("GCP-SQL-14", row)
    assert status == "PASS" and "engine default" in message    # log_min_messages default warning
    assert _record("GCP-SQL-25", row)[0] == "PASS"              # log_error_verbosity default
    assert _record("GCP-SQL-12", row)[0] == "FAIL"              # log_connections default off


def test_sql_server_defaults_and_the_password_policy_scope():
    row = F.sql_instance("s", version="SQLSERVER_2019_STANDARD", flags={})
    assert _record("GCP-SQL-18", row)[0] == "PASS"              # external scripts default off
    assert _record("GCP-SQL-19", row)[0] == "PASS"              # cross db ownership chaining off
    assert _record("GCP-SQL-24", row)[0] == "PASS"              # contained db auth off
    assert _record("GCP-SQL-22", row)[0] == "FAIL"              # remote access defaults ON
    assert _record("GCP-SQL-23", row)[0] == "FAIL"              # 3625 defaults off
    assert _record("GCP-SQL-08", row)[0] == "PASS"              # no password policy on SQL Server


# ── organization policy: restoreDefault is Google's default, not "undecided" ──
def test_restore_default_at_the_project_beats_the_organizations_enforcement():
    org = F.org_policy_asset("compute.vmExternalIpAccess", all_values="DENY", node="org")
    proj = F.asset(I.PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{F.PROJECT}",
                   org_policy=[{"constraint": "constraints/compute.vmExternalIpAccess",
                                "restoreDefault": {}}])
    rows = _project_rows("GCP-ORG-07", {"org_policies": [org, proj]})
    assert rows[0][1] == "FAIL"
    rows = _project_rows("GCP-ORG-07", {"org_policies": [org]})
    assert rows[0][1] == "PASS"


# ── logging: the CIS reference filter, exact alert matching, the sink's destination ──
def test_the_cis_reference_filter_for_project_ownership_changes_is_accepted():
    # CIS GCP 5.0.0 §2.4's reference filter, in full (the ADD clause included)
    cis = ('(protoPayload.serviceName="cloudresourcemanager.googleapis.com") AND '
           '(ProjectOwnership OR projectOwnerInvitee) OR '
           '(protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND '
           'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner") OR '
           '(protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND '
           'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")')
    rows = _project_rows("GCP-LOG-04", {"log_metrics": [F.log_metric("ownership", cis)],
                                        "alert_policies": [F.alert_policy("a", "ownership")]})
    assert rows[0][1] == "PASS"
    # Without the ADD clause, a grant of roles/owner matches only if the entry's text carries
    # "ProjectOwnership" or "projectOwnerInvitee", which this scan cannot see: not
    # established (it was a PASS while coverage was "some term present", R-43).
    truncated = cis.rsplit(" OR (", 1)[0]
    rows = _project_rows("GCP-LOG-04", {"log_metrics": [F.log_metric("ownership", truncated)],
                                        "alert_policies": [F.alert_policy("a", "ownership")]})
    assert rows[0][1] == "WARN" and "a grant of roles/owner" in rows[0][2]


def test_an_alert_on_a_metric_whose_name_merely_extends_ours_does_not_count():
    rows = _project_rows("GCP-LOG-04", {"log_metrics": [F.log_metric("owner", F.METRIC_FILTERS["owner"])],
                                        "alert_policies": [F.alert_policy("a", "owner-unrelated")]})
    assert rows[0][1] == "FAIL"
    rows = _project_rows("GCP-LOG-04", {"log_metrics": [F.log_metric("owner", F.METRIC_FILTERS["owner"])],
                                        "alert_policies": [F.alert_policy("a", "owner")]})
    assert rows[0][1] == "PASS"


def test_a_sink_into_the_projects_own_bucket_is_not_an_export():
    own = F.log_sink("to-self")
    own["resource"]["data"]["destination"] = (
        f"logging.googleapis.com/projects/{F.PROJECT_ID}/locations/global/buckets/_Default")
    assert _project_rows("GCP-LOG-02", {"log_sinks": [own]})[0][1] == "FAIL"
    away = F.log_sink("to-central")
    away["resource"]["data"]["destination"] = "bigquery.googleapis.com/projects/acme-logs/datasets/audit"
    assert _project_rows("GCP-LOG-02", {"log_sinks": [away]})[0][1] == "PASS"


# ── compute: project metadata is the inherited layer ─────────────────────────
def test_project_wide_os_login_satisfies_the_instance_ssh_checks():
    inst = F.instance("v", metadata={"ssh-keys": X.SSH_KEY})
    rows = _project_rows("GCP-VM-03", {"instances": [inst], "compute_projects": [F.compute_project()]})
    assert rows[0][1] == "PASS"
    rows = _project_rows("GCP-VM-23", {"instances": [inst], "compute_projects": [F.compute_project()]})
    assert rows[0][1] == "PASS"
    rows = _project_rows("GCP-VM-03", {"instances": [inst], "compute_projects": [F.compute_project(oslogin="FALSE")]})
    assert rows[0][1] == "FAIL"
    rows = _project_rows("GCP-VM-23", {"instances": [inst], "compute_projects": [F.compute_project(oslogin="FALSE")]})
    assert rows[0][1] == "FAIL"


def test_a_serial_console_enabled_at_the_project_is_a_finding_on_each_instance():
    proj = F.compute_project()
    proj["resource"]["data"]["commonInstanceMetadata"]["items"].append(
        {"key": "serial-port-enable", "value": "TRUE"})
    rows = _project_rows("GCP-VM-05", {"instances": [F.instance("v")], "compute_projects": [proj]})
    assert rows[0][1] == "FAIL"
    rows = _project_rows("GCP-VM-05", {"instances": [F.instance("v", metadata={"serial-port-enable": "FALSE"})],
                                       "compute_projects": [proj]})
    assert rows[0][1] == "PASS", "the instance's own FALSE overrides the project"


def test_an_instance_without_the_service_accounts_key_has_no_account():
    bare = F.asset("compute.googleapis.com/Instance", "//compute.googleapis.com/x/instances/v", {"name": "v"})
    assert _record("GCP-VM-01", bare)[0] == "PASS"
    assert _record("GCP-VM-02", bare)[0] == "PASS"


# ── IAM-12, KMS-02, NET-30 ────────────────────────────────────────────────────
def test_a_wildcard_subdomain_referrer_is_a_restriction_not_everything():
    row = F.api_key("k", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}],
                                       "browserKeyRestrictions": {"allowedReferrers": ["*.example.com/*"]}})
    assert _record("GCP-IAM-12", row)[0] == "PASS"
    row = F.api_key("k", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}],
                                       "browserKeyRestrictions": {"allowedReferrers": ["*/*"]}})
    assert _record("GCP-IAM-12", row)[0] == "FAIL"


def test_the_public_key_viewer_role_is_public_by_design():
    assert _record("GCP-KMS-02", F.kms_key_iam("k", ("roles/cloudkms.publicKeyViewer", "allUsers")))[0] == "PASS"
    assert _record("GCP-KMS-02", F.kms_key_iam("k", ("roles/cloudkms.cryptoKeyDecrypter", "allUsers")))[0] == "FAIL"


def test_a_hierarchical_policy_opening_only_https_is_not_a_high_finding():
    web = X.firewall_policy("p", X.policy_rule(1000, src=X.INTERNET,
                                               l4=({"ipProtocol": "tcp", "ports": ["443"]},)))
    assert _record("GCP-NET-30", web)[0] == "PASS"
    ssh = X.firewall_policy("p", X.policy_rule(1000, src=X.INTERNET,
                                               l4=({"ipProtocol": "tcp", "ports": ["22"]},)))
    assert _record("GCP-NET-30", ssh)[0] == "FAIL"
