"""engine/gcp_checks_iam GCP-IAM-15..36 and engine/gcp_checks_org GCP-ORG-19..52 — the IAM,
organization-policy, API-key and essential-contact controls added from the research
catalogue, over the fake Cloud Asset Inventory.

Every record check meets a configured, a misconfigured and an unstated resource and must
answer PASS, FAIL and WARN (never a PASS from silence). Every project check is driven
through gcp_checks.evaluate with the joins it needs present, absent and unstated. The
organization-policy kinds (boolean_off, list, loosen, values) and the managed twins are
pinned, and the tiers are checked against Google's own baseline list.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_iam as X                                            # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402
from engine import gcp_checks_iam as IAM, gcp_checks_org as O            # noqa: E402

SA = "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com"
SA_EMAIL = "app-sa@acme-prod.iam.gserviceaccount.com"
NEW_IDS = X.NEW_IAM_IDS + X.NEW_ORG_IDS


def _verdict(cid, row, *, collected_at=F.COLLECTED_AT, project_ids=None):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      project_ids={F.PROJECT: F.PROJECT_ID} if project_ids is None else project_ids,
                      collected_at=collected_at)
    for mod in C._MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    rec = I.normalize(snap)[family][0]
    return C.CHECKS[cid][1](rec)


def _status(cid, row, **kw):
    return _verdict(cid, row, **kw)[0]


def _project_rows(cid, rows, *, project=F.PROJECT, projects=None):
    """One project check through gcp_checks.evaluate over the given family rows."""
    fams = C.PROJECT_CHECKS[cid][0]
    all_rows = {f: [] for f in fams}
    all_rows.update(rows)
    numbers = projects or [project]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows=all_rows, projects=numbers,
                      project_ids={F.PROJECT: F.PROJECT_ID, F.DEV: F.DEV_ID, X.SANDBOX: X.SANDBOX_ID},
                      ancestors={n: [f"organizations/{F.ORG}"] for n in numbers},
                      collected_at=F.COLLECTED_AT)
    return [(r.status, r.resource, r.message) for r in C.evaluate(snap).results if r.check_id == cid]


def _one(cid, rows, **kw):
    out = _project_rows(cid, rows, **kw)
    assert len(out) == 1, out
    return out[0]


def _empty_iam(node="project"):
    if node == "org":
        return F.asset("cloudresourcemanager.googleapis.com/Organization",
                       f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}", iam={}, project="")
    return F.asset(I.PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{F.PROJECT}", iam={})


# ── record checks: configured / misconfigured / unstated ─────────────────────
CASES = [
    ("GCP-IAM-15", F.project_iam(("roles/viewer", "group:a@acme.com"), ("roles/editor", SA)),
     F.project_iam(("roles/editor", "group:devs@acme.com")), _empty_iam()),
    ("GCP-IAM-16", F.org_iam(("roles/viewer", "group:a@acme.com"), ("roles/editor", SA)),
     F.org_iam(("roles/owner", "group:a@acme.com")), _empty_iam("org")),
    ("GCP-IAM-17", F.project_iam(("roles/owner", "group:a@acme.com", "group:b@acme.com", "group:c@acme.com")),
     F.project_iam(("roles/owner", "group:a@acme.com", "user:b@acme.com", "user:c@acme.com", "user:d@acme.com")),
     _empty_iam()),
    ("GCP-IAM-18", F.project_iam(("roles/viewer", "group:a@acme.com")),
     F.project_iam(("roles/viewer", "deleted:user:gone@acme.com?uid=1234567890")), _empty_iam()),
    ("GCP-IAM-19", F.project_iam(("roles/viewer", "group:a@acme.com")),
     F.project_iam(("roles/viewer", "domain:acme.com")), _empty_iam()),
    ("GCP-IAM-20", X.iam_asset(("roles/storage.admin", ["group:t@acme.com"], X.FUTURE)),
     X.iam_asset(("roles/storage.admin", ["group:t@acme.com"], X.EXPIRED)), _empty_iam()),
    ("GCP-IAM-23", F.project_iam(("roles/viewer", "group:a@acme.com")),
     F.project_iam(("roles/iam.securityAdmin", "group:sec@acme.com")), _empty_iam()),
    ("GCP-IAM-24", F.project_iam(("roles/viewer", SA)),
     F.project_iam(("roles/viewer", "serviceAccount:x@other-proj.iam.gserviceaccount.com")), _empty_iam()),
    ("GCP-IAM-25", F.service_account_iam(SA_EMAIL, ("roles/iam.serviceAccountUser", "group:a@acme.com")),
     F.service_account_iam(SA_EMAIL, ("roles/owner", "group:a@acme.com")),
     F.asset("iam.googleapis.com/ServiceAccount", f"//iam.googleapis.com/projects/p/serviceAccounts/{SA_EMAIL}", iam={})),
    ("GCP-IAM-26", F.service_account(F.DEFAULT_SA, disabled=True), F.service_account(F.DEFAULT_SA),
     F.asset("iam.googleapis.com/ServiceAccount", "//iam.googleapis.com/projects/p/serviceAccounts/x", {})),
    ("GCP-IAM-29", F.api_key("k"), X.api_key_bound("k", SA_EMAIL), None),
    ("GCP-IAM-31", F.essential_contact("security@acme.com", "SECURITY"),
     F.essential_contact("someone@gmail.com", "SECURITY"),
     F.asset("essentialcontacts.googleapis.com/Contact", "//essentialcontacts.googleapis.com/projects/p/contacts/1", {})),
    ("GCP-IAM-32", X.contact("a@acme.com", "SECURITY", validation="VALID"),
     X.contact("a@acme.com", "SECURITY", validation="INVALID"), F.essential_contact("a@acme.com", "SECURITY")),
    ("GCP-IAM-33", F.custom_role("ro", "storage.buckets.list"),
     F.custom_role("granter", "storage.buckets.setIamPolicy"),
     F.asset("iam.googleapis.com/Role", "//iam.googleapis.com/projects/p/roles/x", {"name": "x"})),
    ("GCP-IAM-34", F.org_iam(("roles/viewer", "group:a@acme.com")),
     F.org_iam(("roles/storage.admin", "group:a@acme.com")), _empty_iam("org")),
    ("GCP-IAM-35", F.project_iam(("roles/iam.serviceAccountKeyAdmin", SA)),
     F.project_iam(("roles/iam.serviceAccountKeyAdmin", "group:ops@acme.com")), _empty_iam()),
    ("GCP-IAM-36", F.project_iam(("roles/owner", "group:a@acme.com"), ("roles/viewer", "user:a@acme.com")),
     F.project_iam(("roles/owner", "user:a@acme.com")), _empty_iam()),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_record_check_on_a_configured_a_misconfigured_and_an_unstated_resource(cid, good, bad, unstated):
    assert _status(cid, good) == "PASS", cid
    assert _status(cid, bad) == "FAIL", cid
    if unstated is not None:
        assert _status(cid, unstated) == "WARN", f"{cid}: silence must not pass"


def test_every_new_record_check_is_covered_by_a_case():
    record_ids = {cid for cid in X.NEW_IAM_IDS if cid in C.CHECKS}
    assert record_ids == {c[0] for c in CASES}


# ── the hierarchy-level checks and their project-node counterpart ────────────
def test_basic_and_service_admin_roles_at_the_root_are_not_judged_on_a_project_node():
    row = F.project_iam(("roles/owner", "group:a@acme.com"), ("roles/storage.admin", "group:b@acme.com"))
    assert _verdict("GCP-IAM-16", row) == ("PASS", "project node; owner and editor here are judged by GCP-IAM-15/17/36")
    assert _status("GCP-IAM-34", row) == "PASS"
    folder = X.iam_asset(("roles/editor", ["group:a@acme.com"]), node="folder")
    assert _status("GCP-IAM-16", folder) == "FAIL"
    assert _status("GCP-IAM-34", X.iam_asset(("roles/redis.viewer", ["group:a@acme.com"]), node="folder")) == "FAIL"


def test_a_service_account_with_a_basic_role_at_the_root_is_iam_02s_not_iam_16s():
    assert _status("GCP-IAM-16", F.org_iam(("roles/owner", SA))) == "PASS"
    assert _status("GCP-IAM-02", F.org_iam(("roles/owner", SA))) == "FAIL"


def test_the_owner_count_ignores_deleted_principals_and_counts_distinct_members():
    row = F.project_iam(("roles/owner", "group:a@acme.com", "deleted:user:x@acme.com?uid=1", "group:b@acme.com",
                         "group:c@acme.com", "group:a@acme.com"))
    status, msg = _verdict("GCP-IAM-17", row)
    assert status == "PASS" and msg.startswith("3 owner")


def test_a_privileged_role_held_by_a_group_is_not_a_direct_user_grant():
    assert _status("GCP-IAM-36", F.project_iam(("roles/iam.securityAdmin", "group:a@acme.com"))) == "PASS"
    assert _status("GCP-IAM-36", F.project_iam(("roles/iam.securityAdmin", "user:a@acme.com"))) == "FAIL"
    assert _status("GCP-IAM-36", F.project_iam(("roles/compute.admin", "user:a@acme.com"))) == "FAIL"


def test_an_expired_condition_needs_a_collection_time_to_be_judged():
    row = X.iam_asset(("roles/storage.admin", ["group:t@acme.com"], X.EXPIRED))
    assert _status("GCP-IAM-20", row, collected_at=0.0) == "WARN"
    status, msg = _verdict("GCP-IAM-20", row)
    assert status == "FAIL" and "expired" in msg and "group:t@acme.com" in msg
    untimed = X.iam_asset(("roles/storage.admin", ["group:t@acme.com"], 'resource.name.startsWith("x")'))
    assert _status("GCP-IAM-20", untimed, collected_at=0.0) == "PASS", "no time bound: nothing to date"


def test_cross_project_detection_excludes_service_agents_and_needs_the_project_id():
    agent = F.project_iam(("roles/viewer", "serviceAccount:service-123@gcp-sa-pubsub.iam.gserviceaccount.com"),
                          ("roles/editor", "serviceAccount:123456@cloudbuild.gserviceaccount.com"),
                          ("roles/editor", f"serviceAccount:{F.DEFAULT_SA}"))
    assert _verdict("GCP-IAM-24", agent) == ("PASS", "no user-managed service account is bound")
    foreign = F.project_iam(("roles/viewer", "serviceAccount:x@other-proj.iam.gserviceaccount.com"),
                            ("roles/viewer", "serviceAccount:y@acme-dev.iam.gserviceaccount.com"))
    status, msg = _verdict("GCP-IAM-24", foreign, project_ids={F.PROJECT: F.PROJECT_ID, F.DEV: F.DEV_ID})
    assert status == "FAIL"
    assert "other-proj, not visible in this scan" in msg and "acme-dev, in scope" in msg
    assert _status("GCP-IAM-24", foreign, project_ids={}) == "WARN", "no project id: the home cannot be compared"
    assert _status("GCP-IAM-24", F.org_iam(("roles/viewer", SA))) == "PASS", "an org node is not a project"


def test_a_bound_api_key_with_an_api_target_passes_and_the_all_apis_target_does_not():
    restricted = X.api_key_bound("k", SA_EMAIL, restrictions={"apiTargets": [{"service": "maps.googleapis.com"}]})
    assert _status("GCP-IAM-29", restricted) == "PASS"
    everything = X.api_key_bound("k", SA_EMAIL, restrictions={"apiTargets": [{"service": "cloudapis.googleapis.com"}]})
    assert _status("GCP-IAM-29", everything) == "FAIL"
    deleted = X.api_key_bound("k", SA_EMAIL)
    deleted["resource"]["data"]["deleteTime"] = "2025-12-02T00:00:00Z"
    assert _status("GCP-IAM-29", deleted) == "PASS"


def test_iam_12_treats_the_cloudapis_target_as_no_api_restriction():
    row = F.api_key("k", restrictions={"apiTargets": [{"service": "cloudapis.googleapis.com"}],
                                       "serverKeyRestrictions": {"allowedIps": ["203.0.113.4"]}})
    status, msg = _verdict("GCP-IAM-12", row)
    assert status == "FAIL" and "cloudapis.googleapis.com" in msg
    row = F.api_key("k", restrictions={"apiTargets": [{"service": "maps.googleapis.com"}],
                                       "serverKeyRestrictions": {"allowedIps": ["203.0.113.4"]}})
    assert _status("GCP-IAM-12", row) == "PASS"


def test_the_resource_level_setiampolicy_check_leaves_the_hierarchy_forms_to_iam_10():
    both = F.custom_role("x", "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.setIamPolicy")
    assert _status("GCP-IAM-33", both) == "PASS" and _status("GCP-IAM-10", both) == "FAIL"
    bucket = F.custom_role("x", "storage.buckets.setIamPolicy")
    assert _status("GCP-IAM-33", bucket) == "FAIL" and _status("GCP-IAM-10", bucket) == "PASS"
    assert _status("GCP-IAM-33", F.custom_role("x", "storage.buckets.setIamPolicy", deleted=True)) == "PASS"


# ── project checks: the joins ─────────────────────────────────────────────────
DISABLED = F.service_account("old@acme-prod.iam.gserviceaccount.com", disabled=True)
ENABLED = F.service_account(SA_EMAIL)


def test_a_disabled_service_account_still_bound_fails_and_unbound_passes():
    bound = F.project_iam(("roles/viewer", "serviceAccount:old@acme-prod.iam.gserviceaccount.com"))
    status, _r, msg = _one("GCP-IAM-21", {"service_accounts": [DISABLED], "resource_manager_iam": [bound]})
    assert status == "FAIL" and "old@acme-prod" in msg and "roles/viewer" in msg
    clean = F.project_iam(("roles/viewer", SA))
    assert _one("GCP-IAM-21", {"service_accounts": [DISABLED], "resource_manager_iam": [clean]})[0] == "PASS"
    assert _one("GCP-IAM-21", {"service_accounts": [ENABLED], "resource_manager_iam": [clean]})[0] == "PASS"
    assert _one("GCP-IAM-21", {"service_accounts": [DISABLED]})[0] == "WARN", "no IAM policy: not judged"
    org_bound = F.org_iam(("roles/viewer", "serviceAccount:old@acme-prod.iam.gserviceaccount.com"))
    status, _r, msg = _one("GCP-IAM-21", {"service_accounts": [DISABLED], "resource_manager_iam": [clean, org_bound]})
    assert status == "FAIL", "a binding inherited from the organization counts"


def test_an_enabled_service_account_without_a_hierarchy_role_is_a_review_candidate():
    clean = F.project_iam(("roles/viewer", "group:a@acme.com"))
    status, _r, msg = _one("GCP-IAM-22", {"service_accounts": [ENABLED], "resource_manager_iam": [clean]})
    assert status == "FAIL" and SA_EMAIL in msg and "resource-level grants not examined" in msg
    bound = F.project_iam(("roles/viewer", SA))
    assert _one("GCP-IAM-22", {"service_accounts": [ENABLED], "resource_manager_iam": [bound]})[0] == "PASS"
    assert _one("GCP-IAM-22", {"service_accounts": [DISABLED], "resource_manager_iam": [clean]})[0] == "PASS", \
        "a disabled orphan is the desired end state"
    assert _one("GCP-IAM-22", {"service_accounts": [ENABLED]})[0] == "WARN"
    org_bound = F.org_iam(("roles/viewer", SA))
    assert _one("GCP-IAM-22", {"service_accounts": [ENABLED], "resource_manager_iam": [clean, org_bound]})[0] == "PASS"


def test_a_privileged_service_account_with_a_user_managed_key_is_the_toxic_combination():
    key = F.sa_key(SA_EMAIL, "k1")
    editor = F.project_iam(("roles/editor", SA))
    status, _r, msg = _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [editor]})
    assert status == "FAIL" and "roles/editor" in msg and "1 active user-managed key" in msg
    viewer = F.project_iam(("roles/viewer", SA))
    assert _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [viewer]})[0] == "PASS"
    disabled_key = F.sa_key(SA_EMAIL, "k1", disabled=True)
    assert _one("GCP-IAM-27", {"service_account_keys": [disabled_key], "resource_manager_iam": [editor]})[0] == "PASS"
    system_key = F.sa_key(SA_EMAIL, "k1", user_managed=False)
    assert _one("GCP-IAM-27", {"service_account_keys": [system_key], "resource_manager_iam": [editor]})[0] == "PASS"
    assert _one("GCP-IAM-27", {"service_account_keys": [key]})[0] == "WARN", "keys but no policy: not judged"
    admin_at_org = F.org_iam(("roles/compute.admin", SA))
    assert _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [viewer, admin_at_org]})[0] == "FAIL"


def test_r11_a_key_named_by_unique_id_joins_its_account_through_the_listing():
    # Review finding R-11: Cloud Asset Inventory names a ServiceAccountKey asset
    # .../serviceAccounts/<UNIQUE_ID>/keys/<KEY>, never by email; the join is the listing's
    # uniqueId -> email, and an id nothing listed carries is not established, never a PASS.
    uid = "104857600000000000009"
    key = F.sa_key(SA_EMAIL, "k1", unique_id=uid)
    assert SA_EMAIL not in key["name"] and SA_EMAIL not in key["resource"]["data"]["name"]
    owner = F.project_iam(("roles/owner", SA))
    listed = F.service_account(SA_EMAIL, unique_id=uid)
    status, _r, msg = _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [owner],
                                          "service_accounts": [listed]})
    assert status == "FAIL" and SA_EMAIL in msg and "roles/owner" in msg, msg
    viewer = F.project_iam(("roles/viewer", SA))
    assert _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [viewer],
                               "service_accounts": [listed]})[0] == "PASS"
    status, _r, msg = _one("GCP-IAM-27", {"service_account_keys": [key], "resource_manager_iam": [owner]})
    assert status == "WARN" and uid in msg and "not established" in msg, msg


def test_more_than_one_active_user_managed_key_fails_and_disabled_or_system_keys_do_not_count():
    k1, k2 = F.sa_key(SA_EMAIL, "k1"), F.sa_key(SA_EMAIL, "k2")
    status, _r, msg = _one("GCP-IAM-28", {"service_account_keys": [k1, k2]})
    assert status == "FAIL" and "(2 keys)" in msg
    assert _one("GCP-IAM-28", {"service_account_keys": [k1]})[0] == "PASS"
    assert _one("GCP-IAM-28", {"service_account_keys": [k1, F.sa_key(SA_EMAIL, "k2", disabled=True)]})[0] == "PASS"
    assert _one("GCP-IAM-28", {"service_account_keys": [k1, F.sa_key(SA_EMAIL, "k2", user_managed=False)]})[0] == "PASS"
    other = F.sa_key("b@acme-prod.iam.gserviceaccount.com", "k9")
    assert _one("GCP-IAM-28", {"service_account_keys": [k1, other]})[0] == "PASS", "one key each"


def test_the_other_contact_categories_are_judged_together_and_inherit_from_the_organization():
    status, _r, msg = _one("GCP-IAM-30", {"essential_contacts": []})
    assert status == "FAIL" and "LEGAL, SUSPENSION, TECHNICAL" in msg
    status, _r, msg = _one("GCP-IAM-30", {"essential_contacts": [F.essential_contact("ops@acme.com", "TECHNICAL")]})
    assert status == "FAIL" and msg.startswith("no essential contact for LEGAL, SUSPENSION")
    assert _one("GCP-IAM-30", {"essential_contacts": [F.essential_contact("ops@acme.com")]})[0] == "PASS", "ALL counts"
    two = [F.essential_contact("ops@acme.com", "TECHNICAL", "SUSPENSION"), F.essential_contact("legal@acme.com", "LEGAL")]
    assert _one("GCP-IAM-30", {"essential_contacts": two})[0] == "PASS"
    assert _one("GCP-IAM-30", {"essential_contacts": [X.org_contact("all@acme.com")]})[0] == "PASS"
    security_only = [F.essential_contact("sec@acme.com", "SECURITY")]
    assert _one("GCP-IAM-30", {"essential_contacts": security_only})[0] == "FAIL"
    assert _one("GCP-IAM-14", {"essential_contacts": security_only})[0] == "PASS", "SECURITY stays GCP-IAM-14's"


# ── organization policies: every new constraint in its three states ───────────
@pytest.mark.parametrize("cid", X.NEW_ORG_IDS)
def test_each_new_constraint_enforced_loosened_and_absent(cid):
    constraint = O.CONSTRAINTS[cid][0]
    status, _r, msg = _one(cid, {"org_policies": [X.enforcing(cid)]})
    assert status == "PASS" and f"{constraint} enforced at project" in msg
    status, _r, msg = _one(cid, {"org_policies": [X.loosening(cid)]})
    assert status == "FAIL" and msg.startswith(f"{constraint} explicitly")
    status, _r, msg = _one(cid, {"org_policies": []})
    assert status == "WARN" and "not established" in msg
    status, _r, _m = _one(cid, {"org_policies": [X.enforcing(cid, node="org")]})
    assert status == "PASS", "enforced at the organization reaches the project"
    status, _r, _m = _one(cid, {"org_policies": [X.enforcing(cid, node="org"), X.loosening(cid)]})
    assert status == "FAIL", "the project's own explicit policy wins over the organization's"


def test_the_inverted_boolean_reads_enforced_as_the_defect():
    cid = "GCP-ORG-51"
    assert O.CONSTRAINTS[cid][1] == "boolean_off"
    status, _r, msg = _one(cid, {"org_policies": [X.policy_asset("cloudbuild.useBuildServiceAccount", enforced=True)]})
    assert status == "FAIL" and "explicitly enforced (the insecure state)" in msg
    assert _one(cid, {"org_policies": [X.policy_asset("cloudbuild.useBuildServiceAccount", enforced=False)]})[0] == "PASS"
    assert "disable-enforce" in O.DEFS[cid].remediation


def test_the_value_constraint_judges_the_chosen_value():
    cid, c = "GCP-ORG-41", "iam.serviceAccountKeyExposureResponse"
    assert _one(cid, {"org_policies": [X.policy_asset(c, allowed=["DISABLE_KEY"])]})[0] == "PASS"
    assert _one(cid, {"org_policies": [X.policy_asset(c, allowed=["WAIT_FOR_ABUSE"])]})[0] == "FAIL"
    assert _one(cid, {"org_policies": [X.policy_asset(c, all_values="ALLOW")]})[0] == "FAIL"
    assert _one(cid, {"org_policies": [X.policy_asset(c, denied=["WAIT_FOR_ABUSE"])]})[0] == "PASS"
    assert _one(cid, {"org_policies": [X.policy_asset(c)]})[0] == "WARN", "a policy that decides nothing"
    assert "DISABLE_KEY" in O.DEFS[cid].remediation


def test_a_google_restricted_default_is_only_a_defect_when_explicitly_loosened():
    cid, c = "GCP-ORG-37", "iam.allowServiceAccountCredentialLifetimeExtension"
    status, _r, msg = _one(cid, {"org_policies": [X.policy_asset(c, allowed=["sa@p.iam.gserviceaccount.com"])]})
    assert status == "FAIL" and "explicitly loosened" in msg
    assert _one(cid, {"org_policies": [X.policy_asset(c, all_values="DENY")]})[0] == "PASS"
    assert _one(cid, {"org_policies": [X.policy_asset(c, denied=["sa@p.iam.gserviceaccount.com"])]})[0] == "PASS"
    status, _r, msg = _one(cid, {"org_policies": []})
    assert status == "WARN" and "Google's managed default restricts it" in msg
    cid52 = "GCP-ORG-52"
    status, _r, msg = _one(cid52, {"org_policies": [X.policy_asset("resourcemanager.allowedExportDestinations",
                                                                   allowed=["organizations/999"])]})
    assert status == "FAIL" and O.DEFS[cid52].severity == "HIGH"


def test_a_list_constraint_counts_any_restriction_as_enforcement():
    cid, c = "GCP-ORG-32", "gcp.restrictNonCmekServices"
    assert _one(cid, {"org_policies": [X.policy_asset(c, denied=["storage.googleapis.com"])]})[0] == "PASS"
    assert _one(cid, {"org_policies": [X.policy_asset(c, all_values="DENY")]})[0] == "PASS"
    assert _one(cid, {"org_policies": [X.policy_asset(c, all_values="ALLOW")]})[0] == "FAIL"
    assert _one(cid, {"org_policies": [X.policy_asset(c)]})[0] == "WARN"
    fwd = "compute.vmCanIpForward"
    assert _one("GCP-ORG-27", {"org_policies": [X.policy_asset(fwd, allowed=["projects/p/zones/z/instances/nat"])]})[0] == "PASS"


def test_the_existing_kinds_are_unchanged():
    assert _one("GCP-ORG-07", {"org_policies": [F.org_policy_asset("compute.vmExternalIpAccess", allowed=["projects/p/zones/z/instances/i"])]})[0] == "WARN", \
        "deny_all with specific allowed values stays undecidable, as before"
    assert _one("GCP-ORG-04", {"org_policies": [F.org_policy_asset("iam.allowedPolicyMemberDomains", allowed=["C0123abc"])]})[0] == "PASS"
    assert _one("GCP-ORG-04", {"org_policies": [F.org_policy_asset("iam.allowedPolicyMemberDomains", all_values="ALLOW")]})[0] == "FAIL"
    assert _one("GCP-ORG-08", {"org_policies": [F.org_policy_asset("compute.requireOsLogin", enforced=False)]})[0] == "FAIL"


# ── managed twins ─────────────────────────────────────────────────────────────
def test_a_managed_twin_enforced_satisfies_the_legacy_check():
    managed = X.policy_asset("iam.managed.disableServiceAccountKeyCreation", enforced=True, node="org")
    status, _r, msg = _one("GCP-ORG-01", {"org_policies": [managed]})
    assert status == "PASS" and "enforced at organizations" in msg
    fwd = X.policy_asset("compute.managed.restrictProtocolForwardingCreationForTypes", enforced=True)
    assert _one("GCP-ORG-10", {"org_policies": [fwd]})[0] == "PASS", "a managed boolean twin of a list constraint"
    contacts = X.policy_asset("essentialcontacts.managed.allowedContactDomains", allowed=["@acme.com"])
    assert _one("GCP-ORG-16", {"org_policies": [contacts]})[0] == "PASS"
    members = X.policy_asset("iam.managed.allowedPolicyMembers", allowed=["principalSet://iam.googleapis.com/organizations/1"])
    assert _one("GCP-ORG-04", {"org_policies": [members]})[0] == "PASS"
    upload = X.policy_asset("iam.managed.disableServiceAccountKeyUpload", enforced=False)
    assert _one("GCP-ORG-02", {"org_policies": [upload]})[0] == "FAIL", "a twin explicitly off is the same defect"


def test_twins_at_one_node_pass_if_either_is_enforced_and_the_nearest_node_still_wins():
    legacy_off = X.policy_asset("iam.disableServiceAccountKeyCreation", enforced=False)
    managed_on = X.policy_asset("iam.managed.disableServiceAccountKeyCreation", enforced=True)
    assert _one("GCP-ORG-01", {"org_policies": [legacy_off, managed_on]})[0] == "PASS"
    managed_on_org = X.policy_asset("iam.managed.disableServiceAccountKeyCreation", enforced=True, node="org")
    assert _one("GCP-ORG-01", {"org_policies": [legacy_off, managed_on_org]})[0] == "FAIL", \
        "the project's explicit off is nearer than the organization's managed on"
    for legacy, twins in O.TWINS.items():
        assert legacy in {c for c, _k, _w in O.CONSTRAINTS.values()}, legacy
        assert all(".managed." in t for t in twins), legacy


# ── declarations and tiers ────────────────────────────────────────────────────
def test_every_new_declaration_explains_itself():
    for cid in NEW_IDS:
        d = C.DEFS[cid]
        assert len(d.risk) >= 200, cid
        assert len(d.steps) >= 2 and d.impact, cid
        assert "gcloud " in d.remediation, cid
        assert d.provider == "gcp" and d.permissions, cid
        assert cid not in O.DEFS or cid in C.PROJECT_CHECKS, cid


def test_the_tiers_match_googles_baseline_list_and_are_stated_in_every_risk_text():
    baseline = {c for c, t in O.TIER.items() if t == O.BASELINE}
    assert baseline == {"iam.disableServiceAccountKeyCreation", "iam.disableServiceAccountKeyUpload",
                        "iam.automaticIamGrantsForDefaultServiceAccounts", "iam.allowedPolicyMemberDomains",
                        "essentialcontacts.allowedContactDomains",
                        "compute.restrictProtocolForwardingCreationForTypes", "storage.uniformBucketLevelAccess"}
    phrases = {O.BASELINE: "security-baseline (secure-by-default) bundle",
               O.DEFAULT: "Google's managed default already restricts",
               O.RECOMMENDED: "NOT in Google's secure-by-default set"}
    for cid, (constraint, kind, _what) in O.CONSTRAINTS.items():
        t = O.tier(constraint)
        assert phrases[t] in O.DEFS[cid].risk, cid
        for other, phrase in phrases.items():
            if other != t:
                assert phrase not in O.DEFS[cid].risk, cid
        assert constraint in O.EXPLOIT and len(O.EXPLOIT[constraint]) > 80, cid
        assert kind in O.KINDS, cid
    assert O.tier("compute.requireOsLogin") == O.RECOMMENDED
    assert O.tier("iam.disableCrossProjectServiceAccountUsage") == O.DEFAULT
    assert {c for c, t in O.TIER.items() if t == O.DEFAULT} <= {c for c, _k, _w in O.CONSTRAINTS.values()}


def test_the_existing_ids_keep_their_constraint_kind_and_severity():
    assert O.CONSTRAINTS["GCP-ORG-01"][:2] == ("iam.disableServiceAccountKeyCreation", "boolean")
    assert O.CONSTRAINTS["GCP-ORG-07"][:2] == ("compute.vmExternalIpAccess", "deny_all")
    assert O.CONSTRAINTS["GCP-ORG-16"][:2] == ("essentialcontacts.allowedContactDomains", "allow_list")
    assert O.CONSTRAINTS["GCP-ORG-18"][:2] == ("iam.disableCrossProjectServiceAccountUsage", "boolean")
    assert all(O.DEFS[f"GCP-ORG-{n:02d}"].severity == "MEDIUM" for n in range(1, 19))
    assert len(O.CONSTRAINTS) == 52 and list(O.CONSTRAINTS) == [f"GCP-ORG-{n:02d}" for n in range(1, 53)]
    assert IAM.DEFS["GCP-IAM-14"].severity == "LOW" and "GCP-IAM-14" in C.PROJECT_CHECKS


# ── the estates ───────────────────────────────────────────────────────────────
def test_every_new_check_fails_and_passes_in_the_exposed_estate_and_never_fails_in_the_hardened_one():
    exposed = C.evaluate(I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT))
    statuses = {}
    for r in exposed.results:
        statuses.setdefault(r.check_id, set()).add(r.status)
    for cid in NEW_IDS:
        assert {"PASS", "FAIL"} <= statuses.get(cid, set()), (cid, statuses.get(cid))
    hardened = C.evaluate(I.collect(F.FakeAssets(F.hardened_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT))
    failing = sorted({r.check_id for r in hardened.results if r.status == "FAIL" and r.check_id in NEW_IDS})
    assert failing == [], f"the hardened estate fails new checks: {failing}"
    assert [r for r in hardened.results if r.check_id == "GCP-IAM-32" and r.status == "WARN"], \
        "the core fixture's contact states no validation, and that is a WARN not a PASS"


def test_the_sandbox_project_carries_each_defect_once():
    scan = C.evaluate(I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT))
    sandbox = f"//cloudresourcemanager.googleapis.com/projects/{X.SANDBOX}"
    fails = {r.check_id for r in scan.results if r.status == "FAIL" and r.resource == sandbox}
    assert {"GCP-IAM-15", "GCP-IAM-17", "GCP-IAM-18", "GCP-IAM-19", "GCP-IAM-20", "GCP-IAM-21", "GCP-IAM-22",
            "GCP-IAM-23", "GCP-IAM-24", "GCP-IAM-27", "GCP-IAM-28", "GCP-IAM-35", "GCP-IAM-36"} <= fails
    iam_24 = next(r for r in scan.results if r.check_id == "GCP-IAM-24" and r.resource == sandbox)
    assert "home project acme-prod, in scope" in iam_24.message
    assert X.SANDBOX_ADMIN_SA not in iam_24.message, "a service account in its own project is not cross-project"
